package access

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
	"github.com/ownship/agent/internal/hostproxy"
	"google.golang.org/protobuf/encoding/protojson"
)

// Guards runs one loopback listener per protected exposure; every ingress targets its URL. The
// state file keeps each port, policy and upstream, so a tunnel's target is back after a restart.
type Guards struct {
	path     string
	bind     string
	reporter *Reporter
	trust    func(netip.Addr) bool
	mu       sync.Mutex
	m        map[string]*served
}

type served struct {
	port     int
	endpoint string
	upstream *url.URL
	guard    *Guard
	server   *http.Server
	policy   *agentv1.AccessPolicy
}

type savedGuard struct {
	Port     int             `json:"port"`
	Endpoint string          `json:"endpoint"`
	Upstream string          `json:"upstream"`
	Policy   json.RawMessage `json:"policy"`
}

// OpenGuards restores the guards saved at path. bind is the listen address, OWNSHIP_ACCESS_BIND
// in production; trustedProxy is an extra peer allowed to set X-Forwarded-For.
func OpenGuards(path, bind, trustedProxy string, reporter *Reporter) *Guards {
	if bind == "" {
		bind = "127.0.0.1"
	}
	g := &Guards{path: path, bind: bind, reporter: reporter, m: map[string]*served{}}
	extra, _ := netip.ParseAddr(strings.TrimSpace(trustedProxy))
	g.trust = func(a netip.Addr) bool { return a.IsLoopback() || (extra.IsValid() && a == extra.Unmap()) }
	saved := map[string]savedGuard{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &saved)
	}
	for key, s := range saved {
		pol := &agentv1.AccessPolicy{}
		if protojson.Unmarshal(s.Policy, pol) != nil {
			continue
		}
		_, _ = g.ensure(key, s.Endpoint, pol, s.Upstream, s.Port)
	}
	return g
}

// Ensure serves key's guard in front of upstream and returns the URL ingresses should target.
func (g *Guards) Ensure(key, endpointID string, policy *agentv1.AccessPolicy, upstream string) (string, error) {
	u, err := g.ensure(key, endpointID, policy, upstream, 0)
	if err != nil {
		return "", err
	}
	g.save()
	return u, nil
}

func (g *Guards) ensure(key, endpointID string, policy *agentv1.AccessPolicy, upstream string, port int) (string, error) {
	up, err := url.Parse(upstream)
	if err != nil || up.Host == "" {
		return "", fmt.Errorf("access guard: bad upstream %q", upstream)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if s, ok := g.m[key]; ok && s.endpoint == endpointID {
		s.upstream, s.policy = up, policy
		s.guard.Update(policy)
		return g.url(s.port), nil
	} else if ok {
		_ = s.server.Close()
		delete(g.m, key)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(g.bind, fmt.Sprint(port)))
	if err != nil && port != 0 {
		ln, err = net.Listen("tcp", net.JoinHostPort(g.bind, "0"))
	}
	if err != nil {
		return "", fmt.Errorf("access guard: %w", err)
	}
	s := &served{port: ln.Addr().(*net.TCPAddr).Port, endpoint: endpointID, upstream: up, policy: policy}
	proxy := hostproxy.To(func() *url.URL { return s.upstreamURL(g) }, hostproxy.Options{KeepForwarded: true})
	s.guard = New(policy, endpointID, proxy, Options{TrustForwardedFrom: g.trust, Report: g.record})
	s.server = hostproxy.Serve(ln, s.guard)
	g.m[key] = s
	return g.url(s.port), nil
}

func (s *served) upstreamURL(g *Guards) *url.URL {
	g.mu.Lock()
	defer g.mu.Unlock()
	return s.upstream
}

func (g *Guards) record(d Decision) {
	if g.reporter != nil {
		g.reporter.Record(d)
	}
}

func (g *Guards) url(port int) string {
	host := g.bind
	if host == "0.0.0.0" || host == "::" || host == "" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, fmt.Sprint(port))
}

// Has reports whether key is guarded.
func (g *Guards) Has(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.m[key]
	return ok
}

// Drop stops key's guard; nothing reaches the target through it afterwards.
func (g *Guards) Drop(key string) {
	g.mu.Lock()
	s, ok := g.m[key]
	delete(g.m, key)
	g.mu.Unlock()
	if ok {
		_ = s.server.Close()
		g.save()
	}
}

func (g *Guards) save() {
	if g.path == "" {
		return
	}
	g.mu.Lock()
	out := map[string]savedGuard{}
	for k, s := range g.m {
		b, err := protojson.Marshal(s.policy)
		if err != nil {
			continue
		}
		out[k] = savedGuard{Port: s.port, Endpoint: s.endpoint, Upstream: s.upstream.String(), Policy: b}
	}
	g.mu.Unlock()
	b, err := json.Marshal(out)
	if err != nil {
		return
	}
	tmp := g.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, g.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(tmp)
	}
}
