package executors

import (
	"github.com/ownship/agent/internal/balancer"
	"github.com/ownship/agent/internal/cloudflare"
	"github.com/ownship/agent/internal/endpoint"
	"github.com/ownship/agent/internal/lanproxy"
	"github.com/ownship/agent/internal/tsingress"
)

// A nil proxy stored in an interface is not a nil interface, so absent providers are passed as nil.
func newEndpoints(cf *cloudflare.Router, lan *lanproxy.Proxy, ts *tsingress.Ingress, waker *Waker, bal *balancer.Manager, store *endpoint.Store) *endpoint.Manager {
	var l endpoint.LAN
	if lan != nil {
		l = lan
	}
	var t endpoint.Tailnet
	if ts != nil {
		t = ts
	}
	return endpoint.New(cf, l, t, waker, bal, store)
}
