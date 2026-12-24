package access

import (
	"net/netip"
	"slices"
	"strings"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// covers matches a prefix on a segment boundary: /admin covers /admin/x, not /administrator.
func covers(prefix, path string) bool {
	p := prefix
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	if p == "/" || p == "" {
		return true
	}
	return path == p || strings.HasPrefix(path, p+"/")
}

func ruleLen(prefix string) int {
	if len(prefix) > 1 {
		return len(strings.TrimSuffix(prefix, "/"))
	}
	return len(prefix)
}

// decide applies the longest covering rule; no covering rule denies. needMFA means the person
// would pass with a second factor.
func decide(rules []*agentv1.AccessRule, path string, c Claims, ip netip.Addr) (allow, needMFA bool, reason string) {
	var best *agentv1.AccessRule
	for _, r := range rules {
		if covers(r.GetPathPrefix(), path) && (best == nil || ruleLen(r.GetPathPrefix()) > ruleLen(best.GetPathPrefix())) {
			best = r
		}
	}
	if best == nil {
		return false, false, "no rule covers this path"
	}
	if !admits(best, c) {
		return false, false, "not allowed by the rule for " + best.GetPathPrefix()
	}
	if cidrs := best.GetIpCidrs(); len(cidrs) > 0 && !inAny(cidrs, ip) {
		return false, false, "address not allowed"
	}
	if best.GetRequireMfa() && !c.MFA {
		return false, true, "two-factor sign-in required"
	}
	return true, false, ""
}

func admits(r *agentv1.AccessRule, c Claims) bool {
	kind, id, _ := strings.Cut(c.Sub, ":")
	switch kind {
	case "user":
		if r.GetOrg() || slices.Contains(r.GetUsers(), id) {
			return true
		}
		for _, role := range c.Roles {
			if slices.Contains(r.GetRoles(), role) {
				return true
			}
		}
	case "guest":
		return slices.Contains(r.GetGuests(), id)
	}
	return false
}

func inAny(cidrs []string, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	for _, s := range cidrs {
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(ip.Unmap()) {
			return true
		}
		if a, err := netip.ParseAddr(s); err == nil && a == ip.Unmap() {
			return true
		}
	}
	return false
}
