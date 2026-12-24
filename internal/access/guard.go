package access

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

const (
	SessionCookie = "__Host-ownship_access"
	StateCookie   = "__Host-ownship_state"
	TokenHeader   = "Ownship-Access-Token"
	reservedPath  = "/.ownship/"
	stateTTL      = 10 * time.Minute
)

// Decision is one request's outcome, counted into the next AccessReport.
type Decision struct {
	EndpointID, Subject, Path, IP, Reason string
	Allowed                               bool
}

type Options struct {
	// Which peers may tell the client address in X-Forwarded-For; nil means loopback only.
	TrustForwardedFrom func(netip.Addr) bool
	Report             func(Decision)
	Now                func() time.Time
}

// Guard decides every request to one endpoint before next sees it.
type Guard struct {
	endpointID string
	spec       atomic.Pointer[agentv1.AccessPolicy]
	next       http.Handler
	opts       Options
}

func New(spec *agentv1.AccessPolicy, endpointID string, next http.Handler, opts Options) *Guard {
	if opts.TrustForwardedFrom == nil {
		opts.TrustForwardedFrom = func(a netip.Addr) bool { return a.IsLoopback() }
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	g := &Guard{endpointID: endpointID, next: next, opts: opts}
	g.Update(spec)
	return g
}

// Update swaps the policy; requests in flight finish under the old one.
func (g *Guard) Update(spec *agentv1.AccessPolicy) {
	if spec == nil {
		spec = &agentv1.AccessPolicy{}
	}
	g.spec.Store(spec)
}

func (g *Guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	spec := g.spec.Load()
	if strings.HasPrefix(r.URL.Path, reservedPath) {
		g.reserved(w, r, spec)
		return
	}
	if !spec.GetProtected() {
		g.next.ServeHTTP(w, r)
		return
	}
	p := r.URL.Path
	if ambiguousPath(r.URL) {
		http.Error(w, "bad path", http.StatusBadRequest)
		return
	}
	if p == "" {
		p = "/"
	}
	ip := g.clientIP(r)
	if raw := r.Header.Get(TokenHeader); raw != "" {
		id, ok := matchToken(raw, spec.GetTokenHashes())
		if !ok {
			g.report(Decision{Subject: "token", Path: p, IP: ip.String(), Reason: "unknown service token"})
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		g.report(Decision{Subject: "token:" + id, Path: p, IP: ip.String(), Allowed: true})
		g.forward(w, r, Claims{Sub: "token:" + id})
		return
	}
	c, ok := g.session(r, spec)
	if !ok {
		g.report(Decision{Subject: "anonymous", Path: p, IP: ip.String(), Reason: "no session"})
		g.challenge(w, r, spec, false)
		return
	}
	allow, needMFA, reason := decide(spec.GetRules(), p, c, ip)
	if !allow {
		g.report(Decision{Subject: c.Sub, Path: p, IP: ip.String(), Reason: reason})
		if needMFA && isNavigation(r) {
			g.challenge(w, r, spec, true)
			return
		}
		deniedPage(w, reason)
		return
	}
	g.report(Decision{Subject: c.Sub, Path: p, IP: ip.String(), Allowed: true})
	g.forward(w, r, c)
}

func (g *Guard) session(r *http.Request, spec *agentv1.AccessPolicy) (Claims, bool) {
	ck, err := r.Cookie(SessionCookie)
	if err != nil {
		return Claims{}, false
	}
	c, err := verifyToken(ck.Value, spec.GetKeys(), "endpoint:"+g.endpointID, spec.GetOrgId(), g.opts.Now())
	if err != nil || revoked(spec, c) {
		return Claims{}, false
	}
	return c, true
}

func revoked(spec *agentv1.AccessPolicy, c Claims) bool {
	nb := spec.GetNotBefore()
	if t, ok := nb[c.Sub]; ok && c.Iat < t {
		return true
	}
	if c.Sid != "" {
		if t, ok := nb["sid:"+c.Sid]; ok && c.Iat < t {
			return true
		}
	}
	return false
}

// challenge sends a browser to log in and anything else a 401: a script can't follow a login page.
func (g *Guard) challenge(w http.ResponseWriter, r *http.Request, spec *agentv1.AccessPolicy, mfa bool) {
	if !isNavigation(r) || spec.GetLoginUrl() == "" {
		w.Header().Set("WWW-Authenticate", `Ownship realm="access"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	state := randomToken()
	hash := sha256Hex(state)
	http.SetCookie(w, &http.Cookie{Name: stateCookieName(hash), Value: state, Path: "/", MaxAge: int(stateTTL.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	q := url.Values{}
	q.Set("e", g.endpointID)
	q.Set("rd", "https://"+r.Host+r.URL.RequestURI())
	q.Set("s", hash)
	if mfa {
		q.Set("mfa", "1")
	}
	sep := "?"
	if strings.Contains(spec.GetLoginUrl(), "?") {
		sep = "&"
	}
	http.Redirect(w, r, spec.GetLoginUrl()+sep+q.Encode(), http.StatusFound)
}

func (g *Guard) reserved(w http.ResponseWriter, r *http.Request, spec *agentv1.AccessPolicy) {
	switch r.URL.Path {
	case reservedPath + "callback":
		g.callback(w, r, spec)
	case reservedPath + "logout":
		http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		target := "/"
		if u, err := url.Parse(spec.GetLoginUrl()); err == nil && spec.GetLoginUrl() != "" {
			u.Path = path.Join(path.Dir(u.Path), "logout")
			u.RawQuery = ""
			target = u.String()
		}
		http.Redirect(w, r, target, http.StatusFound)
	default:
		http.NotFound(w, r)
	}
}

func (g *Guard) callback(w http.ResponseWriter, r *http.Request, spec *agentv1.AccessPolicy) {
	q := r.URL.Query()
	c, err := verifyToken(q.Get("t"), spec.GetKeys(), "endpoint:"+g.endpointID, spec.GetOrgId(), g.opts.Now())
	if err != nil || len(c.St) < stateNameLen {
		http.Error(w, "invalid login", http.StatusBadRequest)
		return
	}
	name := stateCookieName(c.St)
	st, err := r.Cookie(name)
	if err != nil {
		http.Error(w, "login expired, try again", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(c.St), []byte(sha256Hex(st.Value))) != 1 {
		http.Error(w, "invalid login", http.StatusBadRequest)
		return
	}
	rd := sameHostRedirect(q.Get("rd"), r.Host)
	maxAge := int(c.Exp - g.opts.Now().Unix())
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: q.Get("t"), Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, rd, http.StatusFound)
}

// sameHostRedirect keeps a post-login redirect on this host, so the callback can't be an open redirect.
func sameHostRedirect(rd, host string) string {
	u, err := url.Parse(rd)
	if err != nil || rd == "" {
		return "/"
	}
	if u.Host != "" && !strings.EqualFold(u.Host, host) {
		return "/"
	}
	if u.Host == "" && (strings.HasPrefix(rd, "//") || !strings.HasPrefix(rd, "/")) {
		return "/"
	}
	if strings.HasPrefix(u.Path, reservedPath) {
		return "/"
	}
	return u.RequestURI()
}

// forward strips what the app must not see or trust, then says who is asking.
func (g *Guard) forward(w http.ResponseWriter, r *http.Request, c Claims) {
	out := r.Clone(r.Context())
	for k := range out.Header {
		if strings.HasPrefix(strings.ToLower(k), "ownship-") {
			out.Header.Del(k)
		}
	}
	stripCookies(out)
	out.Header.Set("Ownship-User-Id", c.Sub)
	user := c.Email
	if user == "" {
		user = c.Sub
	}
	out.Header.Set("Ownship-User", user)
	if ck, err := r.Cookie(SessionCookie); err == nil && !strings.HasPrefix(c.Sub, "token:") {
		out.Header.Set("Ownship-Access-Jwt", ck.Value)
	}
	g.next.ServeHTTP(w, out)
}

const stateNameLen = 16

// One state cookie per login, named by its hash, so a second tab never overwrites the first.
func stateCookieName(hash string) string {
	return StateCookie + "_" + hash[:stateNameLen]
}

func stripCookies(r *http.Request) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, ck := range cookies {
		if ck.Name != SessionCookie && !strings.HasPrefix(ck.Name, StateCookie) {
			r.AddCookie(ck)
		}
	}
}

func (g *Guard) clientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, _ := netip.ParseAddr(host)
	if remote.IsValid() && g.opts.TrustForwardedFrom(remote.Unmap()) {
		// Our own proxies append the peer they saw, so the rightmost entry is the real client.
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
				return a.Unmap()
			}
		}
	}
	return remote.Unmap()
}

func (g *Guard) report(d Decision) {
	if g.opts.Report != nil {
		d.EndpointID = g.endpointID
		g.opts.Report(d)
	}
}

func matchToken(raw string, hashes []string) (string, bool) {
	sum := sha256Hex(raw)
	ok := 0
	for _, h := range hashes {
		ok |= subtle.ConstantTimeCompare([]byte(sum), []byte(h))
	}
	id, _, _ := strings.Cut(raw, ".")
	return id, ok == 1
}

func isNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" {
		return m == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// Upstreams merge slashes and decode %2F differently, so any path two servers could read apart is refused.
func ambiguousPath(u *url.URL) bool {
	raw := strings.ToLower(u.EscapedPath())
	if strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") || strings.Contains(raw, "%2e") || strings.Contains(u.Path, "\\") {
		return true
	}
	segs := strings.Split(u.Path, "/")
	for i, seg := range segs {
		if seg == "." || seg == ".." || (seg == "" && i > 0 && i < len(segs)-1) {
			return true
		}
	}
	return false
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
