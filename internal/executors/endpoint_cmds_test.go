package executors

import (
	"context"
	"strings"
	"testing"

	"github.com/ownship/agent/internal/endpoint"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func TestAnEndpointUpdateIsAnsweredEvenWhenRefused(t *testing.T) {
	d := &Deployer{services: loadServiceState("")}
	for name, tc := range map[string]struct {
		spec *agentv1.EndpointSpec
		want string
	}{
		"remote host":         {&agentv1.EndpointSpec{Id: "e1", HostTarget: "203.0.113.9:80"}, "not an address of this machine"},
		"stopped workload":    {&agentv1.EndpointSpec{Id: "e1", WorkloadId: "wl1"}, "not running"},
		"neither id nor host": {&agentv1.EndpointSpec{}, "neither a workload nor an id"},
	} {
		t.Run(name, func(t *testing.T) {
			var got *agentv1.EndpointResult
			emit := func(e *agentv1.Event) error { got = e.GetEndpointResult(); return nil }
			err := d.EndpointUpdate(context.Background(), &agentv1.EndpointUpdate{RequestId: "r1", Spec: tc.spec}, emit)
			if err == nil || got == nil || got.GetOk() || got.GetRequestId() != "r1" || !strings.Contains(got.GetError(), tc.want) {
				t.Fatalf("err=%v result=%v", err, got)
			}
		})
	}
}

// A protected workload whose front this run doesn't know must not get a tunnel route straight to the app.
func TestARouteUpdateNeverBypassesAccess(t *testing.T) {
	store := endpoint.OpenStore("")
	_ = store.Put("p1", &agentv1.EndpointSpec{Id: "ep1", Access: &agentv1.AccessPolicy{Protected: true}}, nil)
	d := &Deployer{services: loadServiceState(""), endpoints: endpoint.New(nil, nil, nil, nil, nil, store)}
	d.services.set("p1", "http://10.0.0.9:3000")
	err := d.RouteUpdate(context.Background(), &agentv1.RouteUpdate{ProjectId: "p1", Cloudflare: &agentv1.CloudflareTarget{TunnelId: "t1", ApiToken: "tok"}, Add: []string{"app.example.com"}}, nil)
	if err == nil || !strings.Contains(err.Error(), "Access") {
		t.Fatalf("err = %v", err)
	}
}
