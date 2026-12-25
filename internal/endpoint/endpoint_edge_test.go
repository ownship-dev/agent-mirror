package endpoint

import (
	"context"
	"reflect"
	"strings"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

type fakeEdge struct {
	*calls
	has bool
}

func (f *fakeEdge) Set(key, id, httpTarget, tcp, udp string) error {
	f.has = true
	f.add("edge set %s %s http=%s tcp=%s udp=%s", key, id, httpTarget, tcp, udp)
	return nil
}
func (f *fakeEdge) Drop(key string)     { f.has = false; f.add("edge drop %s", key) }
func (f *fakeEdge) Has(key string) bool { return f.has }

func runEdge(t *testing.T, spec *agentv1.EndpointSpec, withEdge bool) (*fakeEdge, Result, error) {
	t.Helper()
	c := &calls{}
	m := New(fakeCF{c}, nil, fakeTS{calls: c}, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	e := &fakeEdge{calls: c}
	if withEdge {
		m.SetEdge(e)
	}
	m.SetGuards(fakeGuards{c})
	res, err := m.Apply(context.Background(), "wl1", spec, "http://10.0.0.9:3000", nil, func(agentv1.LogStream, string) {}, func(string) error { return nil })
	return e, res, err
}

func edgeCalls(log []string) []string {
	var out []string
	for _, l := range log {
		if strings.HasPrefix(l, "edge ") || strings.HasPrefix(l, "wake ") {
			out = append(out, l)
		}
	}
	return out
}

func TestEdgeHTTPGoesThroughTheGuardAndWakesByName(t *testing.T) {
	spec := &agentv1.EndpointSpec{Id: "ep1", Wake: true, Access: protected, Edge: &agentv1.EdgeTarget{Hostnames: []string{"shop.ownship.app"}, TcpPort: 30001, TargetPort: 22}}
	e, res, err := runEdge(t, spec, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"wake wl1 [shop.ownship.app] -> http://10.0.0.9:3000",
		"edge set wl1 ep1 http=http://127.0.0.1:7000 tcp=10.0.0.9:22 udp=",
	}
	if got := edgeCalls(e.log); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v", got)
	}
	if res.URL != "https://shop.ownship.app" {
		t.Fatalf("url %s", res.URL)
	}
}

func TestEdgeRawPortDefaultsToTheEndpointPort(t *testing.T) {
	e, _, err := runEdge(t, &agentv1.EndpointSpec{Id: "ep1", Edge: &agentv1.EdgeTarget{UdpPort: 30002}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := edgeCalls(e.log); !reflect.DeepEqual(got, []string{"edge set wl1 ep1 http= tcp= udp=10.0.0.9:3000"}) {
		t.Fatalf("calls = %v", got)
	}
}

func TestEdgeIsRefusedWithoutSupportAndDroppedWhenOff(t *testing.T) {
	spec := &agentv1.EndpointSpec{Id: "ep1", Edge: &agentv1.EdgeTarget{Hostnames: []string{"a.ownship.app"}}}
	if _, _, err := runEdge(t, spec, false); err == nil || !strings.Contains(err.Error(), "update the agent") {
		t.Fatalf("err = %v", err)
	}
	c := &calls{}
	m := New(fakeCF{c}, nil, fakeTS{calls: c}, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	e := &fakeEdge{calls: c, has: true}
	m.SetEdge(e)
	if _, err := m.Apply(context.Background(), "wl1", &agentv1.EndpointSpec{Id: "ep1"}, "http://10.0.0.9:3000", nil, func(agentv1.LogStream, string) {}, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got := edgeCalls(c.log); !reflect.DeepEqual(got, []string{"edge drop wl1"}) {
		t.Fatalf("calls = %v", got)
	}
}
