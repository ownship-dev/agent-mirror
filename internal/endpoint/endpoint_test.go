package endpoint

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"testing"

	"github.com/ownship/agent/internal/cloudflare"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
	"github.com/ownship/agent/internal/lanproxy"
)

type calls struct{ log []string }

func (c *calls) add(format string, a ...any) { c.log = append(c.log, fmt.Sprintf(format, a...)) }

type fakeCF struct{ *calls }

func (f fakeCF) RouteAll(_ context.Context, ts []cloudflare.Target, service string) error {
	for _, t := range ts {
		f.add("cf route %s %s dns=%v -> %s", t.Hostname, t.TunnelID, !t.SkipDNS, service)
	}
	return nil
}
func (f fakeCF) Unroute(_ context.Context, t cloudflare.Target) error {
	f.add("cf unroute %s", t.Hostname)
	return nil
}

type fakeWaker struct {
	*calls
	fail bool
}

func (f fakeWaker) Register(key string, hosts []string, target string, _ *agentv1.HealthcheckConfig) error {
	if f.fail {
		return errors.New("no port")
	}
	f.add("wake %s %v -> %s", key, hosts, target)
	return nil
}
func (f fakeWaker) Unregister(key string) { f.add("unwake %s", key) }
func (fakeWaker) URL() string             { return "http://127.0.0.1:9000" }

type fakeBal struct {
	*calls
	has bool
}

func (f fakeBal) AddLocal(p, wl string, ingress bool) (string, error) {
	f.add("bal add %s %s %v", p, wl, ingress)
	return "http://127.0.0.1:9100", nil
}
func (f fakeBal) Has(string) bool { return f.has }
func (f fakeBal) Remove(p string) { f.add("bal remove %s", p) }

type fakeTS struct {
	*calls
	has bool
}

func (f fakeTS) Ensure(_ context.Context, key, host, _ string, target string) (string, error) {
	f.add("ts ensure %s %s -> %s", key, host, target)
	return "https://" + host + ".tail.ts.net", nil
}
func (f fakeTS) Drop(_ context.Context, key string) error { f.add("ts drop %s", key); return nil }
func (f fakeTS) Has(string) bool                          { return f.has }

var cf = &agentv1.CloudflareTarget{Hostname: "app.example.com", ExtraHostnames: []string{"www.example.com"}, TunnelId: "t1", ApiToken: "tok"}

func run(t *testing.T, spec *agentv1.EndpointSpec, balHas bool) ([]string, Result) {
	t.Helper()
	c := &calls{}
	m := New(fakeCF{c}, nil, fakeTS{calls: c}, fakeWaker{calls: c}, fakeBal{calls: c, has: balHas}, nil)
	res, err := m.Apply(context.Background(), "wl1", spec, "http://10.0.0.9:3000", nil, func(agentv1.LogStream, string) {}, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	return c.log, res
}

func TestALegacyDeployAndItsEndpointMakeTheSameCalls(t *testing.T) {
	cases := map[string]*agentv1.Deploy{
		"public":   {ProjectId: "p1", Cloudflare: cf},
		"wake":     {ProjectId: "p1", Cloudflare: cf, WakeOnRequest: true},
		"balanced": {ProjectId: "p1", Cloudflare: cf, Balanced: true},
		"preview":  {ProjectId: "p1", PreviewId: "pr", Cloudflare: cf, Balanced: true},
		"tailnet":  {ProjectId: "p1", Tailscale: &agentv1.TailscaleTarget{Hostname: "app", AuthKey: "k"}},
		"internal": {ProjectId: "p1"},
	}
	for name, legacy := range cases {
		t.Run(name, func(t *testing.T) {
			spec := &agentv1.EndpointSpec{Cloudflare: legacy.Cloudflare, Tailscale: legacy.Tailscale, Wake: legacy.WakeOnRequest, Balanced: legacy.Balanced}
			if legacy.PreviewId == "" {
				spec.ProjectId = legacy.ProjectId
			}
			withEndpoint := &agentv1.Deploy{ProjectId: legacy.ProjectId, Endpoint: spec}
			a, ra := run(t, FromDeploy(legacy), true)
			b, rb := run(t, FromDeploy(withEndpoint), true)
			if !reflect.DeepEqual(a, b) || ra != rb {
				t.Fatalf("legacy %v %+v\nendpoint %v %+v", a, ra, b, rb)
			}
		})
	}
}

func TestRoutesThroughTheWakerAndTheBalancer(t *testing.T) {
	log, res := run(t, &agentv1.EndpointSpec{ProjectId: "p1", Cloudflare: cf, Wake: true, Balanced: true}, false)
	want := []string{
		"wake wl1 [app.example.com www.example.com] -> http://10.0.0.9:3000",
		"bal add p1 wl1 true",
		"cf route app.example.com t1 dns=true -> http://127.0.0.1:9100",
		"cf route www.example.com t1 dns=true -> http://127.0.0.1:9100",
	}
	if !reflect.DeepEqual(log, want) {
		t.Fatalf("calls = %v", log)
	}
	if res.URL != "https://app.example.com" {
		t.Fatalf("url = %s", res.URL)
	}
}

func TestAPreviewNeverTouchesTheProjectBalancer(t *testing.T) {
	log, _ := run(t, FromDeploy(&agentv1.Deploy{ProjectId: "p1", PreviewId: "pr", Balanced: true}), true)
	for _, l := range log {
		if l == "bal remove p1" || l == "bal add p1 wl1 true" {
			t.Fatalf("preview touched the balancer: %v", log)
		}
	}
}

func TestAnUnbalancedProjectDropsItsOldBalancer(t *testing.T) {
	log, res := run(t, &agentv1.EndpointSpec{ProjectId: "p1"}, true)
	if !reflect.DeepEqual(log, []string{"unwake wl1", "bal remove p1"}) || res.URL != "http://10.0.0.9:3000" {
		t.Fatalf("calls = %v url = %s", log, res.URL)
	}
}

func TestAWakerFailureRoutesStraightToTheApp(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, nil, fakeWaker{calls: c, fail: true}, fakeBal{calls: c}, nil)
	_, err := m.Apply(context.Background(), "wl1", &agentv1.EndpointSpec{Cloudflare: cf, Wake: true}, "http://10.0.0.9:3000", nil, func(agentv1.LogStream, string) {}, func(string) error { return nil })
	if err != nil || c.log[0] != "cf route app.example.com t1 dns=true -> http://10.0.0.9:3000" {
		t.Fatalf("err=%v calls=%v", err, c.log)
	}
}

func TestACancelledPhaseStopsBeforeRouting(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, nil, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	stop := errors.New("cancelled")
	_, err := m.Apply(context.Background(), "wl1", &agentv1.EndpointSpec{Cloudflare: cf}, "http://x:1", nil, func(agentv1.LogStream, string) {}, func(string) error { return stop })
	if !errors.Is(err, stop) || len(c.log) != 1 {
		t.Fatalf("err=%v calls=%v", err, c.log)
	}
}

func TestRemoveTakesDownEveryRoute(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, fakeTS{calls: c, has: true}, fakeWaker{calls: c}, fakeBal{calls: c, has: true}, nil)
	if err := m.Remove(context.Background(), "wl1", &agentv1.EndpointSpec{ProjectId: "p1", Cloudflare: cf}); err != nil {
		t.Fatal(err)
	}
	want := []string{"cf unroute app.example.com", "cf unroute www.example.com", "unwake wl1", "bal remove p1", "ts drop wl1"}
	if !reflect.DeepEqual(c.log, want) {
		t.Fatalf("calls = %v", c.log)
	}
}

func lanTestPort(t *testing.T) uint32 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return uint32(ln.Addr().(*net.TCPAddr).Port)
}

func TestServesOnTheLANAndUnroutesOnSwitch(t *testing.T) {
	lan, err := lanproxy.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := &calls{}
	m := New(fakeCF{c}, lan, nil, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	noLog := func(agentv1.LogStream, string) {}
	ok := func(string) error { return nil }
	port := lanTestPort(t)

	spec := &agentv1.EndpointSpec{Lan: &agentv1.LanTarget{Hostnames: []string{"app.lab.lan"}, HttpsPort: port, CaDomain: "lab.lan"}}
	res, err := m.Apply(context.Background(), "wl1", spec, "http://10.0.0.9:3000", nil, noLog, ok)
	if err != nil {
		t.Fatal(err)
	}
	if res.LanCA == "" {
		t.Fatal("the first LAN apply must report the new CA")
	}
	if want := "https://app.lab.lan:" + strconv.Itoa(int(port)); res.URL != want {
		t.Fatalf("url = %s, want %s", res.URL, want)
	}
	if hosts := lan.Hosts("wl1"); len(hosts) != 1 {
		t.Fatalf("hosts = %v", hosts)
	}

	// Exposure switched away: the LAN route must go.
	res, err = m.Apply(context.Background(), "wl1", &agentv1.EndpointSpec{}, "http://10.0.0.9:3000", nil, noLog, ok)
	if err != nil || res.URL != "http://10.0.0.9:3000" || len(lan.Hosts("wl1")) != 0 {
		t.Fatalf("url=%q err=%v hosts=%v", res.URL, err, lan.Hosts("wl1"))
	}
}

func TestRefusesAProviderThisAgentLacks(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, nil, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	noLog := func(agentv1.LogStream, string) {}
	ok := func(string) error { return nil }
	if _, err := m.Apply(context.Background(), "wl1", &agentv1.EndpointSpec{Tailscale: &agentv1.TailscaleTarget{Hostname: "app"}}, "http://x:1", nil, noLog, ok); err == nil {
		t.Fatal("expected an error without a tailscale ingress")
	}
	if _, err := m.Apply(context.Background(), "wl1", &agentv1.EndpointSpec{Lan: &agentv1.LanTarget{Hostnames: []string{"a.lan"}}}, "http://x:1", nil, noLog, ok); err == nil {
		t.Fatal("expected an error without a LAN proxy")
	}
}

// A tunnel route left behind points straight at the app, past Access: a switch must take it down.
func TestLeavingTheTunnelUnroutesItsHostnames(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, fakeTS{calls: c}, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	noLog := func(agentv1.LogStream, string) {}
	ok := func(string) error { return nil }
	apply := func(spec *agentv1.EndpointSpec) {
		t.Helper()
		c.log = nil
		if _, err := m.Apply(context.Background(), "wl1", spec, "http://10.0.0.9:3000", nil, noLog, ok); err != nil {
			t.Fatal(err)
		}
	}
	apply(&agentv1.EndpointSpec{Cloudflare: cf})

	apply(&agentv1.EndpointSpec{Cloudflare: &agentv1.CloudflareTarget{Hostname: "app.example.com", TunnelId: "t1", ApiToken: "tok"}})
	want := []string{"unwake wl1", "cf unroute www.example.com", "cf route app.example.com t1 dns=true -> http://10.0.0.9:3000"}
	if !reflect.DeepEqual(c.log, want) {
		t.Fatalf("dropping a hostname: calls = %v", c.log)
	}

	apply(&agentv1.EndpointSpec{})
	if want := []string{"unwake wl1", "cf unroute app.example.com"}; !reflect.DeepEqual(c.log, want) {
		t.Fatalf("leaving the tunnel: calls = %v", c.log)
	}

	// Nothing was routed by the last apply, so the next one has nothing to take down.
	apply(&agentv1.EndpointSpec{})
	if want := []string{"unwake wl1"}; !reflect.DeepEqual(c.log, want) {
		t.Fatalf("calls = %v", c.log)
	}
}

// A hostname moved to another tunnel is routed there; unrouting it would delete its new DNS record.
func TestMovingAHostnameToAnotherTunnelKeepsIt(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, nil, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	one := &agentv1.CloudflareTarget{Hostname: "app.example.com", TunnelId: "t1", ApiToken: "tok"}
	two := &agentv1.CloudflareTarget{Hostname: "app.example.com", TunnelId: "t2", ApiToken: "tok"}
	for _, target := range []*agentv1.CloudflareTarget{one, two} {
		c.log = nil
		if _, err := m.Apply(context.Background(), "wl1", &agentv1.EndpointSpec{Cloudflare: target}, "http://10.0.0.9:3000", nil, func(agentv1.LogStream, string) {}, func(string) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"unwake wl1", "cf route app.example.com t2 dns=true -> http://10.0.0.9:3000"}; !reflect.DeepEqual(c.log, want) {
		t.Fatalf("calls = %v", c.log)
	}
}
