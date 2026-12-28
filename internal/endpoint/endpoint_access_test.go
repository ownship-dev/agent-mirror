package endpoint

import (
	"context"
	"reflect"
	"strings"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

type fakeGuards struct{ *calls }

func (f fakeGuards) Ensure(key, endpointID string, _ *agentv1.AccessPolicy, upstream string) (string, error) {
	f.add("guard %s %s -> %s", key, endpointID, upstream)
	if strings.HasSuffix(key, TailnetGuardSuffix) {
		return "http://127.0.0.1:7001", nil
	}
	return "http://127.0.0.1:7000", nil
}
func (f fakeGuards) Drop(key string)     { f.add("unguard %s", key) }
func (f fakeGuards) Has(key string) bool { return true }

type plainTS struct{ *calls }

func (f plainTS) Ensure(_ context.Context, key, host, _ string, target string) (string, error) {
	f.add("ts ensure %s %s -> %s", key, host, target)
	return "http://" + host, nil
}
func (f plainTS) Drop(_ context.Context, key string) error { f.add("ts drop %s", key); return nil }
func (f plainTS) Has(string) bool                          { return true }

var protected = &agentv1.AccessPolicy{Protected: true, OrgId: "o"}

func runGuarded(t *testing.T, spec *agentv1.EndpointSpec, ts Tailnet) ([]string, error) {
	t.Helper()
	c := &calls{}
	if ts == nil {
		ts = fakeTS{calls: c}
	} else if p, ok := ts.(plainTS); ok {
		p.calls = c
		ts = p
	}
	m := New(fakeCF{c}, nil, ts, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	m.SetGuards(fakeGuards{c})
	_, err := m.Apply(context.Background(), "wl1", spec, "http://10.0.0.9:3000", nil, func(agentv1.LogStream, string) {}, func(string) error { return nil })
	return c.log, err
}

func TestProtectedPublicRoutesThroughGuard(t *testing.T) {
	log, err := runGuarded(t, &agentv1.EndpointSpec{Id: "ep1", Cloudflare: cf, Wake: true, Access: protected}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"wake wl1 [app.example.com www.example.com] -> http://10.0.0.9:3000",
		"guard wl1 ep1 -> http://127.0.0.1:9000",
		"unguard wl1" + TailnetGuardSuffix,
		"cf route app.example.com t1 dns=true -> http://127.0.0.1:7000",
		"cf route www.example.com t1 dns=true -> http://127.0.0.1:7000",
	}
	if !reflect.DeepEqual(log, want) {
		t.Fatalf("calls = %v", log)
	}
}

func TestUnprotectedPublicStaysDirect(t *testing.T) {
	log, err := runGuarded(t, &agentv1.EndpointSpec{Id: "ep1", Cloudflare: cf}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"unwake wl1",
		"unguard wl1",
		"unguard wl1" + TailnetGuardSuffix,
		"cf route app.example.com t1 dns=true -> http://10.0.0.9:3000",
		"cf route www.example.com t1 dns=true -> http://10.0.0.9:3000",
	}
	if !reflect.DeepEqual(log, want) {
		t.Fatalf("calls = %v", log)
	}
}

func TestProtectedTailnetGetsItsOwnGuard(t *testing.T) {
	log, err := runGuarded(t, &agentv1.EndpointSpec{Id: "ep1", Tailscale: &agentv1.TailscaleTarget{Hostname: "app"}, Access: protected}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(log, "guard wl1"+TailnetGuardSuffix+" ep1 -> http://10.0.0.9:3000") || !contains(log, "ts ensure wl1 app -> http://127.0.0.1:7001") {
		t.Fatalf("calls = %v", log)
	}
}

func TestTailnetProtectedNeedsHTTPS(t *testing.T) {
	log, err := runGuarded(t, &agentv1.EndpointSpec{Id: "ep1", Tailscale: &agentv1.TailscaleTarget{Hostname: "app"}, Access: protected}, plainTS{})
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("plain tailnet served a protected endpoint: %v", err)
	}
	if !contains(log, "ts drop wl1") {
		t.Fatalf("the plain node stayed up: %v", log)
	}
}

func TestProtectedNeedsAccessOnTheAgent(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, nil, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	_, err := m.Apply(context.Background(), "wl1", &agentv1.EndpointSpec{Id: "ep1", Cloudflare: cf, Access: protected}, "http://10.0.0.9:3000", nil, func(agentv1.LogStream, string) {}, func(string) error { return nil })
	if err == nil {
		t.Fatal("a protected endpoint was exposed without a guard")
	}
	for _, l := range c.log {
		if strings.HasPrefix(l, "cf route") {
			t.Fatalf("routed before refusing: %v", c.log)
		}
	}
}

func TestRemoveDropsGuards(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, nil, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	m.SetGuards(fakeGuards{c})
	_ = m.Remove(context.Background(), "wl1", &agentv1.EndpointSpec{Id: "ep1", Access: protected})
	if !contains(c.log, "unguard wl1") || !contains(c.log, "unguard wl1"+TailnetGuardSuffix) {
		t.Fatalf("calls = %v", c.log)
	}
}

func TestStoreReplaysAccess(t *testing.T) {
	s := OpenStore(t.TempDir() + "/e.json")
	spec := &agentv1.EndpointSpec{Id: "ep1", Access: &agentv1.AccessPolicy{Protected: true, OrgId: "o", NotBefore: map[string]int64{"user:u": 5},
		Rules: []*agentv1.AccessRule{{PathPrefix: "/admin", Roles: []string{"r"}, RequireMfa: true}}}}
	if err := s.Put("wl1", spec, nil); err != nil {
		t.Fatal(err)
	}
	got, _, ok := OpenStore(s.path).Get("wl1")
	if !ok || !got.GetAccess().GetProtected() || got.GetAccess().GetRules()[0].GetPathPrefix() != "/admin" || got.GetAccess().GetNotBefore()["user:u"] != 5 {
		t.Fatalf("access lost across a restart: %v", got)
	}
}

func contains(log []string, s string) bool {
	for _, l := range log {
		if l == s {
			return true
		}
	}
	return false
}

// A domain added later (RouteUpdate) must reach the app the same way the endpoint's own routes do.
func TestRouteTargetIsTheLastApplysFront(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, fakeTS{calls: c}, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	m.SetGuards(fakeGuards{c})
	if _, known, guarded := m.RouteTarget("wl1"); known || guarded {
		t.Fatal("nothing applied yet")
	}
	apply := func(spec *agentv1.EndpointSpec) {
		t.Helper()
		if _, err := m.Apply(context.Background(), "wl1", spec, "http://10.0.0.9:3000", nil, func(agentv1.LogStream, string) {}, func(string) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	apply(&agentv1.EndpointSpec{Id: "ep1", Cloudflare: cf, Access: protected})
	if target, known, guarded := m.RouteTarget("wl1"); !known || !guarded || target != "http://127.0.0.1:7000" {
		t.Fatalf("protected: target=%q known=%v guarded=%v", target, known, guarded)
	}
	apply(&agentv1.EndpointSpec{Id: "ep1", Cloudflare: cf})
	if target, known, guarded := m.RouteTarget("wl1"); !known || guarded || target != "http://10.0.0.9:3000" {
		t.Fatalf("open: target=%q known=%v guarded=%v", target, known, guarded)
	}

	// After a restart only the stored spec is left: a protected one must refuse a direct route.
	store := OpenStore("")
	_ = store.Put("wl2", &agentv1.EndpointSpec{Id: "ep2", Access: protected}, nil)
	restarted := New(fakeCF{c}, nil, nil, fakeWaker{calls: c}, fakeBal{calls: c}, store)
	if _, known, guarded := restarted.RouteTarget("wl2"); known || !guarded {
		t.Fatalf("restarted: known=%v guarded=%v", known, guarded)
	}
	restarted.Forget("wl2")
	if _, known, guarded := restarted.RouteTarget("wl2"); known || guarded {
		t.Fatal("a forgotten key has no route")
	}
}
