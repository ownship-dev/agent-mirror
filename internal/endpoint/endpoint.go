// Package endpoint routes traffic to a workload or a host port: the waker and the balancer in
// front, then each provider (Cloudflare, LAN, tailnet). It is the agent's only networking entry point.
package endpoint

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/ownship/agent/internal/cloudflare"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
	"github.com/ownship/agent/internal/lanproxy"
)

type Waker interface {
	Register(key string, hostnames []string, target string, health *agentv1.HealthcheckConfig) error
	Unregister(key string)
	URL() string
}

type Balancer interface {
	AddLocal(projectID, workloadID string, ingress bool) (string, error)
	Has(projectID string) bool
	Remove(projectID string)
}

type Cloudflare interface {
	RouteAll(ctx context.Context, targets []cloudflare.Target, service string) error
	Unroute(ctx context.Context, t cloudflare.Target) error
}

type LAN interface {
	Set(key string, hosts []string, target string, port int, caDomain string) (string, error)
	Drop(key string) error
	Hosts(key string) []string
}

type Tailnet interface {
	Ensure(ctx context.Context, key, hostname, authKey, target string) (string, error)
	Drop(ctx context.Context, key string) error
	Has(key string) bool
}

// Guards put Access in front of a protected endpoint: each key gets a URL that checks every request.
type Guards interface {
	Ensure(key, endpointID string, policy *agentv1.AccessPolicy, upstream string) (string, error)
	Drop(key string)
	Has(key string) bool
}

// Inference puts the key-checking router in front of a model; Access, when on too, guards the router.
type Inference interface {
	Ensure(key, endpointID, direct string) (string, error)
	Drop(key string)
}

// TailnetGuardSuffix keys the tailnet's own guard, which skips the waker as the node always does.
const TailnetGuardSuffix = "#tailnet"

// Log writes one line to the deploy or endpoint log.
type Log func(stream agentv1.LogStream, msg string)

// Phase reports a step; an error aborts the apply (the deploy was cancelled).
type Phase func(msg string) error

// Edge carries Ownship edge streams to an endpoint; Set replaces a key's route.
type Edge interface {
	Set(key, endpointID, httpTarget, tcp, udp string) error
	Drop(key string)
	Has(key string) bool
}

type Manager struct {
	edge   Edge
	cf     Cloudflare
	lan    LAN
	ts     Tailnet
	waker  Waker
	bal    Balancer
	store  *Store
	guards Guards
	infer  Inference

	mu     sync.Mutex
	routed map[string]string
}

// SetInference enables model endpoints; without it one is refused rather than exposed without keys.
func (m *Manager) SetInference(i Inference) { m.infer = i }

// SetEdge enables Ownship's edge; without it an edge endpoint is refused.
func (m *Manager) SetEdge(e Edge) { m.edge = e }

// SetGuards enables Access; without it a protected endpoint is refused rather than exposed open.
func (m *Manager) SetGuards(g Guards) { m.guards = g }

// New takes nil for a provider this agent cannot serve; asking for it then fails the apply.
func New(cf Cloudflare, lan LAN, ts Tailnet, waker Waker, bal Balancer, store *Store) *Manager {
	if store == nil {
		store = OpenStore("")
	}
	return &Manager{cf: cf, lan: lan, ts: ts, waker: waker, bal: bal, store: store, routed: map[string]string{}}
}

// RouteTarget is where key's tunnel and LAN routes point after this run's last apply. Unknown, a
// key whose stored spec is protected is guarded: a route added then must not go straight to the app.
func (m *Manager) RouteTarget(key string) (target string, known, guarded bool) {
	m.mu.Lock()
	target, known = m.routed[key]
	m.mu.Unlock()
	if spec, _, ok := m.store.Get(key); ok {
		guarded = spec.GetAccess().GetProtected()
	}
	return target, known, guarded
}

func (m *Manager) setRouted(key, target string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if target == "" {
		delete(m.routed, key)
		return
	}
	m.routed[key] = target
}

// Last is the spec most recently applied under key, with the health check its waker uses.
func (m *Manager) Last(key string) (*agentv1.EndpointSpec, *agentv1.HealthcheckConfig, bool) {
	return m.store.Get(key)
}

// Forget drops the record of a key whose routes its owner already removed (a destroyed workload).
func (m *Manager) Forget(key string) {
	m.setRouted(key, "")
	_ = m.store.Delete(key)
}

type Result struct {
	URL string
	// A LAN CA this apply created, for the control plane to replace its copy.
	LanCA string
}

// Apply routes key's traffic as spec says; direct is the workload's own address. Tunnel routes the
// last apply made and this spec drops are taken down, so none is left pointing past Access.
func (m *Manager) Apply(ctx context.Context, key string, spec *agentv1.EndpointSpec, direct string, health *agentv1.HealthcheckConfig, log Log, phase Phase) (Result, error) {
	res := Result{URL: direct}
	cf := spec.GetCloudflare()
	hostnames := RoutableHostnames(cf)
	lanHosts := spec.GetLan().GetHostnames()
	edgeHosts := spec.GetEdge().GetHostnames()
	routeTarget := direct
	if spec.GetWake() && len(hostnames)+len(lanHosts)+len(edgeHosts) > 0 {
		woken := append(append(append([]string{}, hostnames...), lanHosts...), edgeHosts...)
		if err := m.waker.Register(key, woken, direct, health); err != nil {
			log(agentv1.LogStream_LOG_STREAM_SYSTEM_WARN, "wake-on-request disabled: "+err.Error())
		} else {
			routeTarget = m.waker.URL()
			log(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, "wake-on-request active via "+routeTarget)
		}
	} else {
		m.waker.Unregister(key)
	}
	if project := spec.GetProjectId(); project != "" {
		if spec.GetBalanced() {
			if bu, err := m.bal.AddLocal(project, key, true); err != nil {
				log(agentv1.LogStream_LOG_STREAM_SYSTEM_WARN, "load balancer unavailable, routing straight to this replica: "+err.Error())
			} else {
				routeTarget = bu
				log(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, "load balancing replicas via "+bu)
			}
		} else if m.bal.Has(project) {
			m.bal.Remove(project)
		}
	}
	routeTarget, inner, err := m.front(key, spec, routeTarget, direct, log)
	if err != nil {
		return Result{}, err
	}
	routeTarget, tsTarget, err := m.guard(key, spec, routeTarget, inner, log)
	if err != nil {
		return Result{}, err
	}
	m.setRouted(key, routeTarget)
	m.unrouteDropped(ctx, key, cf, log)
	if len(hostnames) > 0 && cf.GetApiToken() != "" {
		if err := phase("configuring Cloudflare routes"); err != nil {
			return Result{}, err
		}
		targets := make([]cloudflare.Target, 0, len(hostnames))
		for _, h := range hostnames {
			log(agentv1.LogStream_LOG_STREAM_SYSTEM, "routing "+h+" -> "+routeTarget)
			targets = append(targets, TargetFor(cf, h))
		}
		if err := m.cf.RouteAll(ctx, targets, routeTarget); err != nil {
			return Result{}, fmt.Errorf("cloudflare route: %w", err)
		}
		if cf.GetHostname() != "" {
			res.URL = "https://" + cf.GetHostname()
		}
	}
	edgeURL, err := m.applyEdge(key, spec, routeTarget, direct, log)
	if err != nil {
		return Result{}, err
	}
	if edgeURL != "" && cf.GetHostname() == "" {
		res.URL = edgeURL
	}
	privateURL, lanCA, err := m.applyPrivate(ctx, key, spec, tsTarget, routeTarget, log, phase)
	if err != nil {
		return Result{}, err
	}
	if privateURL != "" {
		res.URL = privateURL
	}
	res.LanCA = lanCA
	if err := m.store.Put(key, spec, health); err != nil {
		log(agentv1.LogStream_LOG_STREAM_SYSTEM_WARN, "could not save the endpoint, a later update needs a redeploy: "+err.Error())
	}
	return res, nil
}

// unrouteDropped takes down the tunnel routes of the last applied spec that cf no longer has. A
// spec naming hostnames without a token can't be compared, so it leaves them alone.
func (m *Manager) unrouteDropped(ctx context.Context, key string, cf *agentv1.CloudflareTarget, log Log) {
	if len(RoutableHostnames(cf)) > 0 && cf.GetApiToken() == "" {
		return
	}
	last, _, ok := m.store.Get(key)
	old := last.GetCloudflare()
	if !ok || old.GetApiToken() == "" {
		return
	}
	keep := map[string]bool{}
	if cf.GetApiToken() != "" {
		for _, h := range RoutableHostnames(cf) {
			keep[h] = true
		}
	}
	for _, h := range RoutableHostnames(old) {
		if keep[h] {
			continue
		}
		if err := m.cf.Unroute(ctx, TargetFor(old, h)); err != nil {
			log(agentv1.LogStream_LOG_STREAM_SYSTEM_WARN, "could not remove the tunnel route for "+h+": "+err.Error())
			continue
		}
		log(agentv1.LogStream_LOG_STREAM_SYSTEM, "removed the tunnel route for "+h)
	}
}

// front puts the Inference router in front of both targets of a model endpoint, or takes it away.
func (m *Manager) front(key string, spec *agentv1.EndpointSpec, routeTarget, direct string, log Log) (string, string, error) {
	if !spec.GetInference() {
		if m.infer != nil {
			m.infer.Drop(key)
		}
		return routeTarget, direct, nil
	}
	if m.infer == nil {
		return "", "", errors.New("this endpoint serves a model through Inference, which this agent cannot serve; update the agent")
	}
	if spec.GetId() == "" {
		return "", "", errors.New("a model endpoint needs its id")
	}
	// One router per model: it forwards to the engine directly, so wake and balancing do not apply.
	u, err := m.infer.Ensure(key, spec.GetId(), direct)
	if err != nil {
		return "", "", err
	}
	log(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, "Inference checks keys on this endpoint")
	return u, u, nil
}

// guard puts Access in front of both targets of a protected endpoint, or takes it away.
func (m *Manager) guard(key string, spec *agentv1.EndpointSpec, routeTarget, direct string, log Log) (string, string, error) {
	acc := spec.GetAccess()
	if !acc.GetProtected() {
		if m.guards != nil {
			m.guards.Drop(key)
			m.guards.Drop(key + TailnetGuardSuffix)
		}
		return routeTarget, direct, nil
	}
	if m.guards == nil {
		return "", "", errors.New("this endpoint is protected by Access, which this agent cannot serve; update the agent")
	}
	if spec.GetId() == "" {
		return "", "", errors.New("a protected endpoint needs its id")
	}
	front, err := m.guards.Ensure(key, spec.GetId(), acc, routeTarget)
	if err != nil {
		return "", "", err
	}
	log(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, "Access protects this endpoint")
	tsTarget := direct
	if spec.GetTailscale().GetHostname() != "" {
		if tsTarget, err = m.guards.Ensure(key+TailnetGuardSuffix, spec.GetId(), acc, direct); err != nil {
			return "", "", err
		}
	} else {
		m.guards.Drop(key + TailnetGuardSuffix)
	}
	return front, tsTarget, nil
}

// applyEdge lets Ownship's edge reach the endpoint: HTTP through the same front as a tunnel route,
// raw ports straight to the workload.
func (m *Manager) applyEdge(key string, spec *agentv1.EndpointSpec, routeTarget, direct string, log Log) (string, error) {
	e := spec.GetEdge()
	if e == nil || (len(e.GetHostnames()) == 0 && e.GetTcpPort() == 0 && e.GetUdpPort() == 0) {
		if m.edge != nil && m.edge.Has(key) {
			m.edge.Drop(key)
			log(agentv1.LogStream_LOG_STREAM_SYSTEM, "removed from the Ownship edge")
		}
		return "", nil
	}
	if m.edge == nil {
		return "", errors.New("this endpoint is on the Ownship edge, which this agent cannot serve; update the agent")
	}
	if spec.GetId() == "" {
		return "", errors.New("an edge endpoint needs its id")
	}
	httpTarget := ""
	if len(e.GetHostnames()) > 0 {
		httpTarget = routeTarget
	}
	port := e.GetTargetPort()
	if port == 0 {
		port = portOf(direct)
	}
	tcp, udp := "", ""
	if e.GetTcpPort() != 0 {
		tcp = edgeHostPort(direct, port)
	}
	if e.GetUdpPort() != 0 {
		udp = edgeHostPort(direct, port)
	}
	if err := m.edge.Set(key, spec.GetId(), httpTarget, tcp, udp); err != nil {
		return "", fmt.Errorf("edge route: %w", err)
	}
	url := ""
	for _, h := range e.GetHostnames() {
		log(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, "Ownship edge https://"+h+" -> "+routeTarget)
		if url == "" {
			url = "https://" + h
		}
	}
	if tcp != "" {
		log(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, fmt.Sprintf("Ownship edge TCP port %d -> %s", e.GetTcpPort(), tcp))
	}
	if udp != "" {
		log(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, fmt.Sprintf("Ownship edge UDP port %d -> %s", e.GetUdpPort(), udp))
	}
	return url, nil
}

// applyPrivate serves on the LAN or tailnet and removes whichever is no longer wanted.
func (m *Manager) applyPrivate(ctx context.Context, key string, spec *agentv1.EndpointSpec, direct, routeTarget string, log Log, phase Phase) (string, string, error) {
	url, newCA := "", ""
	lan := spec.GetLan()
	if m.lan != nil {
		if len(lan.GetHostnames()) == 0 {
			if len(m.lan.Hosts(key)) > 0 {
				_ = m.lan.Drop(key)
				log(agentv1.LogStream_LOG_STREAM_SYSTEM, "removed LAN routes")
			}
		} else {
			if err := phase("configuring LAN routes"); err != nil {
				return "", "", err
			}
			ca, err := m.lan.Set(key, lan.GetHostnames(), routeTarget, int(lan.GetHttpsPort()), lan.GetCaDomain())
			if err != nil {
				return "", "", fmt.Errorf("lan route: %w", err)
			}
			if ca != "" {
				newCA = ca
				log(agentv1.LogStream_LOG_STREAM_SYSTEM, "created a LAN certificate authority for "+lan.GetCaDomain()+"; download it again from the machine to trust it")
			}
			for _, h := range lan.GetHostnames() {
				log(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, "LAN https://"+h+" -> "+routeTarget)
			}
			url = "https://" + lan.GetHostnames()[0]
			if p := lan.GetHttpsPort(); p != 0 && p != lanproxy.DefaultPort {
				url = fmt.Sprintf("%s:%d", url, p)
			}
		}
	} else if len(lan.GetHostnames()) > 0 {
		return "", "", errors.New("LAN ingress is unavailable on this agent (its CA could not be loaded)")
	}

	ts := spec.GetTailscale()
	if ts.GetHostname() == "" {
		if m.ts != nil && m.ts.Has(key) {
			_ = m.ts.Drop(ctx, key)
			log(agentv1.LogStream_LOG_STREAM_SYSTEM, "removed tailnet node")
		}
		return url, newCA, nil
	}
	if m.ts == nil {
		return "", "", errors.New("Tailscale ingress is unavailable on this agent")
	}
	if err := phase("joining the tailnet"); err != nil {
		return "", "", err
	}
	// The waker routes by public hostname, so a tailnet node always targets the app.
	tsURL, err := m.ts.Ensure(ctx, key, ts.GetHostname(), ts.GetAuthKey(), direct)
	if err != nil {
		return "", "", err
	}
	// Access's cookies are Secure: over plain HTTP a login would never stick.
	if spec.GetAccess().GetProtected() && !strings.HasPrefix(tsURL, "https://") {
		_ = m.ts.Drop(ctx, key)
		return "", "", errors.New("tailnet HTTPS is off: protected endpoints need it (turn on MagicDNS and HTTPS certificates)")
	}
	log(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, "tailnet "+tsURL+" -> "+direct)
	return tsURL, newCA, nil
}

// Remove takes down every route of an endpoint; the workload behind it is untouched. Without
// last, the stored spec says which routes exist.
func (m *Manager) Remove(ctx context.Context, key string, last *agentv1.EndpointSpec) error {
	if last == nil {
		last, _, _ = m.store.Get(key)
	}
	var errs []error
	if cf := last.GetCloudflare(); cf.GetApiToken() != "" {
		for _, h := range RoutableHostnames(cf) {
			if err := m.cf.Unroute(ctx, TargetFor(cf, h)); err != nil {
				errs = append(errs, fmt.Errorf("unroute %s: %w", h, err))
			}
		}
	}
	m.waker.Unregister(key)
	if m.edge != nil {
		m.edge.Drop(key)
	}
	if m.infer != nil {
		m.infer.Drop(key)
	}
	if m.guards != nil {
		m.guards.Drop(key)
		m.guards.Drop(key + TailnetGuardSuffix)
	}
	if p := last.GetProjectId(); p != "" && m.bal.Has(p) {
		m.bal.Remove(p)
	}
	if m.lan != nil {
		if err := m.lan.Drop(key); err != nil {
			errs = append(errs, fmt.Errorf("lan: %w", err))
		}
	}
	if m.ts != nil && m.ts.Has(key) {
		if err := m.ts.Drop(ctx, key); err != nil {
			errs = append(errs, fmt.Errorf("tailnet: %w", err))
		}
	}
	if len(errs) == 0 {
		m.setRouted(key, "")
		_ = m.store.Delete(key)
	}
	return errors.Join(errs...)
}

// FromDeploy is the spec a Deploy without an endpoint stands for, so both kinds take one path.
func FromDeploy(cmd *agentv1.Deploy) *agentv1.EndpointSpec {
	if e := cmd.GetEndpoint(); e != nil {
		return e
	}
	spec := &agentv1.EndpointSpec{
		Cloudflare: cmd.GetCloudflare(),
		Lan:        cmd.GetLan(),
		Tailscale:  cmd.GetTailscale(),
		Wake:       cmd.GetWakeOnRequest(),
		Balanced:   cmd.GetBalanced(),
	}
	// Only a project's primary workload has a balancer; previews and services route straight.
	if cmd.GetPreviewId() == "" && cmd.GetServiceId() == "" {
		spec.ProjectId = cmd.GetProjectId()
	}
	return spec
}

func RoutableHostnames(cf *agentv1.CloudflareTarget) []string {
	var out []string
	if h := cf.GetHostname(); h != "" {
		out = append(out, h)
	}
	return append(out, cf.GetExtraHostnames()...)
}

func TargetFor(cf *agentv1.CloudflareTarget, hostname string) cloudflare.Target {
	return cloudflare.Target{
		Hostname:  hostname,
		TunnelID:  cf.GetTunnelId(),
		APIToken:  cf.GetApiToken(),
		AccountID: cf.GetAccountId(),
		ZoneID:    cf.GetZoneId(),
		SkipDNS:   cf.GetSkipDns(),
	}
}
