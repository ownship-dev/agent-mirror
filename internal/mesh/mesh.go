// Package mesh joins the machine to its org's private network: userspace WireGuard on a netstack,
// so no interface, route or privilege on the host, reaching peers directly or through the gateway.
package mesh

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	probeEvery      = 5 * time.Second
	directTimeout   = 25 * time.Second
	relayFresh      = 30 * time.Second
	stunEvery       = time.Minute
	statusEvery     = time.Minute
	nonceTTL        = 30 * time.Second
	maxLearned      = 8
	defaultRelayBps = 2 << 20
	mtu             = 1280
)

// DefaultSTUN answers on UDP 3478 worldwide and needs no account.
const DefaultSTUN = "stun.cloudflare.com:3478"

type Config struct {
	StateDir string
	STUN     string
	Log      *slog.Logger
	// Resolves a local workload's port to an address the host can dial.
	DialWorkload func(ctx context.Context, workloadID string, port uint32) (string, error)
	// Test hooks; the agent sends both through SetEmit.
	Relay  func(machineID string, data []byte)
	Status func(*agentv1.MeshStatus)
	now    func() time.Time
}

type peer struct {
	id        string
	pub       Key
	ip        netip.Addr
	pairKey   []byte
	given     []netip.AddrPort
	learned   []netip.AddrPort
	direct    netip.AddrPort
	lastPong  time.Time
	lastRelay time.Time
	rtt       time.Duration
	pending   map[[16]byte]pendingPing
}

type pendingPing struct {
	to netip.AddrPort
	at time.Time
}

type Mesh struct {
	cfg Config
	// Only tests set it, to route the fake relay.
	selfID string
	priv   Key
	bind   *bind

	devMu   sync.Mutex
	dev     *device.Device
	tnet    *netstack.Net
	selfIP  netip.Addr
	exports map[string]*export

	mu        sync.Mutex
	enabled   bool
	peers     map[string]*peer
	byPub     map[Key]*peer
	byAddr    map[netip.AddrPort]string
	port      uint16
	reflexive netip.AddrPort
	stunTx    [12]byte
	lastPaths string
	relay     tokenBucket
	out       chan *agentv1.Event
	emitMu    sync.Mutex
	emit      func(*agentv1.Event) error
}

func New(cfg Config) (*Mesh, error) {
	if cfg.STUN == "" {
		cfg.STUN = DefaultSTUN
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	k, err := loadOrCreateKey(filepath.Join(cfg.StateDir, "mesh.key"))
	if err != nil {
		return nil, fmt.Errorf("mesh key: %w", err)
	}
	m := &Mesh{cfg: cfg, priv: k, peers: map[string]*peer{}, byPub: map[Key]*peer{},
		byAddr: map[netip.AddrPort]string{}, exports: map[string]*export{}, out: make(chan *agentv1.Event, 512)}
	m.bind = newBind(m)
	m.relay.setRate(defaultRelayBps)
	return m, nil
}

func (m *Mesh) PublicKey() Key { return m.priv.Public() }

// Apply makes the network what Harbor says; peers and exports not named are dropped.
func (m *Mesh) Apply(u *agentv1.MeshUpdate) error {
	if !u.GetEnabled() {
		m.shutdown()
		return nil
	}
	self, err := netip.ParseAddr(u.GetSelfIp())
	if err != nil || !self.Is4() {
		return fmt.Errorf("mesh: bad address %q", u.GetSelfIp())
	}
	peers := make(map[string]*peer, len(u.GetPeers()))
	for _, p := range u.GetPeers() {
		np, err := m.newPeer(p)
		if err != nil {
			m.cfg.Log.Warn("mesh: peer skipped", "machine_id", p.GetMachineId(), "err", err)
			continue
		}
		peers[np.id] = np
	}

	m.mu.Lock()
	m.enabled = true
	if bps := u.GetRelayBytesPerSec(); bps > 0 {
		m.relay.setRate(float64(bps))
	}
	for id, np := range peers {
		if old, ok := m.peers[id]; ok && old.pub == np.pub {
			np.learned, np.direct, np.lastPong, np.lastRelay, np.rtt, np.pending = old.learned, old.direct, old.lastPong, old.lastRelay, old.rtt, old.pending
		}
	}
	m.peers, m.byPub = peers, map[Key]*peer{}
	for _, p := range peers {
		m.byPub[p.pub] = p
	}
	for a, id := range m.byAddr {
		if _, ok := peers[id]; !ok {
			delete(m.byAddr, a)
		}
	}
	m.mu.Unlock()

	if err := m.ensureDevice(self, peers); err != nil {
		return err
	}
	m.applyExports(u.GetExports())
	go func() {
		m.probeAll()
		m.report()
	}()
	return nil
}

func (m *Mesh) newPeer(p *agentv1.MeshPeer) (*peer, error) {
	pub, err := parseKey(p.GetPublicKey())
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(p.GetMeshIp())
	if err != nil || !ip.Is4() {
		return nil, fmt.Errorf("bad mesh address %q", p.GetMeshIp())
	}
	pk, err := pairKey(m.priv, pub)
	if err != nil {
		return nil, err
	}
	np := &peer{id: p.GetMachineId(), pub: pub, ip: ip, pairKey: pk, pending: map[[16]byte]pendingPing{}}
	for _, c := range p.GetCandidates() {
		if ap, err := netip.ParseAddrPort(c); err == nil {
			np.given = append(np.given, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		}
	}
	return np, nil
}

func (m *Mesh) ensureDevice(self netip.Addr, peers map[string]*peer) error {
	m.devMu.Lock()
	defer m.devMu.Unlock()
	if m.dev != nil && m.selfIP != self {
		m.closeDeviceLocked()
	}
	if m.dev == nil {
		tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{self}, nil, mtu)
		if err != nil {
			return fmt.Errorf("mesh netstack: %w", err)
		}
		dev := device.NewDevice(tdev, m.bind, device.NewLogger(device.LogLevelSilent, ""))
		if err := dev.IpcSet("private_key=" + m.priv.hex() + "\nlisten_port=0\n"); err != nil {
			dev.Close()
			return fmt.Errorf("mesh device: %w", err)
		}
		if err := dev.Up(); err != nil {
			dev.Close()
			return fmt.Errorf("mesh device up: %w", err)
		}
		m.dev, m.tnet, m.selfIP = dev, tnet, self
	}
	var b strings.Builder
	b.WriteString("replace_peers=true\n")
	for _, p := range peers {
		fmt.Fprintf(&b, "public_key=%s\nendpoint=%s\nallowed_ip=%s/32\npersistent_keepalive_interval=10\n", p.pub.hex(), p.id, p.ip)
	}
	return m.dev.IpcSet(b.String())
}

func (m *Mesh) closeDeviceLocked() {
	for id, e := range m.exports {
		e.ln.Close()
		delete(m.exports, id)
	}
	if m.dev != nil {
		m.dev.Close()
	}
	m.dev, m.tnet, m.selfIP = nil, nil, netip.Addr{}
}

func (m *Mesh) shutdown() {
	m.devMu.Lock()
	m.closeDeviceLocked()
	m.devMu.Unlock()
	m.mu.Lock()
	m.enabled = false
	m.peers, m.byPub, m.byAddr = map[string]*peer{}, map[Key]*peer{}, map[netip.AddrPort]string{}
	m.mu.Unlock()
}

func (m *Mesh) Close() { m.shutdown() }

// Dial opens a TCP connection to a peer's export, end to end encrypted.
func (m *Mesh) Dial(ctx context.Context, machineID string, port uint32) (net.Conn, error) {
	m.mu.Lock()
	p, ok := m.peers[machineID]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("machine %s is not in this machine's private network", machineID)
	}
	m.devMu.Lock()
	tnet := m.tnet
	m.devMu.Unlock()
	if tnet == nil || port == 0 || port > 65535 {
		return nil, errors.New("private network is off")
	}
	return tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(p.ip, uint16(port)))
}

// HandlePacket takes a frame the gateway relayed from a peer.
func (m *Mesh) HandlePacket(from string, data []byte) {
	m.mu.Lock()
	p, ok := m.peers[from]
	if ok {
		p.lastRelay = m.cfg.now()
	}
	m.mu.Unlock()
	if ok {
		m.bind.deliver(from, data)
	}
}

// SetEmit points the relay and status reports at the current session.
func (m *Mesh) SetEmit(emit func(*agentv1.Event) error) {
	m.emitMu.Lock()
	m.emit = emit
	m.emitMu.Unlock()
}

func (m *Mesh) send(e *agentv1.Event) {
	m.emitMu.Lock()
	emit := m.emit
	m.emitMu.Unlock()
	if emit != nil {
		_ = emit(e)
	}
}

// relaySend never blocks WireGuard: past the queue or the byte cap a frame is dropped.
func (m *Mesh) relaySend(id string, data []byte) {
	if !m.relay.take(len(data), m.cfg.now()) {
		return
	}
	if m.cfg.Relay != nil {
		m.cfg.Relay(id, data)
		return
	}
	select {
	case m.out <- &agentv1.Event{Payload: &agentv1.Event_MeshPacket{MeshPacket: &agentv1.MeshPacket{MachineId: id, Data: data}}}:
	default:
	}
}

func (m *Mesh) boundPort(p uint16) {
	m.mu.Lock()
	m.port = p
	m.mu.Unlock()
}

func (m *Mesh) directPath(id string) (netip.AddrPort, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.peers[id]
	if !ok || !p.direct.IsValid() || m.cfg.now().Sub(p.lastPong) > directTimeout {
		return netip.AddrPort{}, false
	}
	return p.direct, true
}

func (m *Mesh) peerAt(a netip.AddrPort) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byAddr[a]
	return id, ok
}

// Loop probes paths, refreshes the STUN address and reports status until ctx ends.
func (m *Mesh) Loop(ctx context.Context) {
	probe := time.NewTicker(probeEvery)
	stun := time.NewTicker(stunEvery)
	status := time.NewTicker(statusEvery)
	defer probe.Stop()
	defer stun.Stop()
	defer status.Stop()
	m.querySTUN()
	m.report()
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-m.out:
			m.send(e)
		case <-probe.C:
			m.probeAll()
			m.reportIfChanged()
		case <-stun.C:
			m.querySTUN()
		case <-status.C:
			m.report()
		}
	}
}

func (m *Mesh) probeAll() {
	now := m.cfg.now()
	type send struct {
		to  netip.AddrPort
		raw []byte
	}
	var out []send
	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return
	}
	self := m.priv.Public()
	for _, p := range m.peers {
		for n, pp := range p.pending {
			if now.Sub(pp.at) > nonceTTL {
				delete(p.pending, n)
			}
		}
		if p.direct.IsValid() && now.Sub(p.lastPong) > directTimeout {
			p.direct = netip.AddrPort{}
		}
		// A live direct path only needs its keepalive; otherwise every candidate is tried.
		targets := slices.Concat(p.given, p.learned)
		if p.direct.IsValid() && now.Sub(p.lastPong) < directTimeout/2 {
			targets = []netip.AddrPort{p.direct}
		}
		for _, to := range targets {
			var nonce [16]byte
			_, _ = rand.Read(nonce[:])
			p.pending[nonce] = pendingPing{to: to, at: now}
			out = append(out, send{to: to, raw: probe{kind: probePing, sender: self, nonce: nonce}.marshal(p.pairKey)})
		}
	}
	m.mu.Unlock()
	for _, s := range out {
		_ = m.bind.writeTo(s.raw, s.to)
	}
}

func (m *Mesh) onProbe(from netip.AddrPort, raw []byte) {
	pr, ok := parseProbe(raw)
	if !ok {
		return
	}
	now := m.cfg.now()
	m.mu.Lock()
	p, ok := m.byPub[pr.sender]
	if !ok || !verifyProbe(raw, p.pairKey) {
		m.mu.Unlock()
		return
	}
	var reply []byte
	switch pr.kind {
	case probePing:
		if !slices.Contains(p.given, from) && !slices.Contains(p.learned, from) {
			p.learned = append(p.learned, from)
			if len(p.learned) > maxLearned {
				p.learned = p.learned[1:]
			}
		}
		m.byAddr[from] = p.id
		reply = probe{kind: probePong, sender: m.priv.Public(), nonce: pr.nonce}.marshal(p.pairKey)
	case probePong:
		sent, ok := p.pending[pr.nonce]
		if !ok || sent.to != from {
			m.mu.Unlock()
			return
		}
		delete(p.pending, pr.nonce)
		p.rtt = now.Sub(sent.at)
		// The fastest answering address wins while it keeps answering.
		if !p.direct.IsValid() || now.Sub(p.lastPong) > directTimeout/2 || p.direct == from {
			p.direct = from
		}
		p.lastPong = now
		m.byAddr[from] = p.id
	}
	m.mu.Unlock()
	if reply != nil {
		_ = m.bind.writeTo(reply, from)
	}
}

func (m *Mesh) querySTUN() {
	addr, err := net.ResolveUDPAddr("udp4", m.cfg.STUN)
	if err != nil {
		return
	}
	var tx [12]byte
	_, _ = rand.Read(tx[:])
	m.mu.Lock()
	m.stunTx = tx
	m.mu.Unlock()
	_ = m.bind.writeTo(stunRequest(tx), addr.AddrPort())
}

func (m *Mesh) onSTUN(raw []byte) {
	m.mu.Lock()
	ap, ok := parseSTUN(raw, m.stunTx)
	changed := ok && ap != m.reflexive
	if ok {
		m.reflexive = ap
	}
	m.mu.Unlock()
	if changed {
		go m.report()
	}
}

// Status is this machine's key, where it can be reached and how each peer is reached.
func (m *Mesh) Status() *agentv1.MeshStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

func (m *Mesh) statusLocked() *agentv1.MeshStatus {
	now := m.cfg.now()
	pub := m.priv.Public()
	st := &agentv1.MeshStatus{PublicKey: pub[:], Candidates: m.candidatesLocked()}
	ids := make([]string, 0, len(m.peers))
	for id := range m.peers {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		p := m.peers[id]
		ps := &agentv1.MeshPathStatus{MachineId: id, Path: "down"}
		last := p.lastPong
		if p.lastRelay.After(last) {
			last = p.lastRelay
		}
		switch {
		case p.direct.IsValid() && now.Sub(p.lastPong) <= directTimeout:
			ps.Path, ps.Endpoint, ps.RttMs = "direct", p.direct.String(), uint32(p.rtt.Milliseconds())
		case now.Sub(p.lastRelay) <= relayFresh:
			ps.Path = "relay"
		}
		if !last.IsZero() {
			ps.LastSeenUnix = last.Unix()
		}
		st.Paths = append(st.Paths, ps)
	}
	return st
}

func (m *Mesh) candidatesLocked() []string {
	if m.port == 0 {
		return nil
	}
	var out []string
	for _, a := range localAddrs() {
		out = append(out, netip.AddrPortFrom(a, m.port).String())
	}
	if m.reflexive.IsValid() {
		out = append(out, m.reflexive.String())
	}
	if len(out) > 16 {
		out = out[:16]
	}
	return out
}

// report runs while disabled too: Harbor needs the public key before it can enable the machine.
func (m *Mesh) report() {
	m.mu.Lock()
	st := m.statusLocked()
	m.lastPaths = pathsKey(st)
	m.mu.Unlock()
	if m.cfg.Status != nil {
		m.cfg.Status(st)
		return
	}
	m.send(&agentv1.Event{Payload: &agentv1.Event_MeshStatus{MeshStatus: st}})
}

func (m *Mesh) reportIfChanged() {
	m.mu.Lock()
	changed := pathsKey(m.statusLocked()) != m.lastPaths
	m.mu.Unlock()
	if changed {
		m.report()
	}
}

func pathsKey(st *agentv1.MeshStatus) string {
	var b strings.Builder
	for _, p := range st.GetPaths() {
		b.WriteString(p.GetMachineId() + "=" + p.GetPath() + "@" + p.GetEndpoint() + ";")
	}
	b.WriteString(strings.Join(st.GetCandidates(), ","))
	return b.String()
}

// localAddrs skips loopback, link-local and container bridges, which no other machine can reach.
var localAddrs = func() []netip.Addr {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || containerIface(ifc.Name) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			pfx, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := pfx.Addr().Unmap()
			if ip.IsLinkLocalUnicast() || ip.IsLoopback() || (ip.Is4() && meshRange.Contains(ip)) {
				continue
			}
			out = append(out, ip)
		}
	}
	return out
}

var meshRange = netip.MustParsePrefix("100.96.0.0/16")

func containerIface(name string) bool {
	for _, p := range []string{"docker", "br-", "veth", "podman", "cni", "virbr", "tailscale", "fwbr", "fwpr", "fwln", "tap"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// tokenBucket caps relayed bytes per second, with one second of burst.
type tokenBucket struct {
	mu     sync.Mutex
	rate   float64
	tokens float64
	at     time.Time
}

func (t *tokenBucket) setRate(r float64) {
	t.mu.Lock()
	t.rate = r
	t.mu.Unlock()
}

func (t *tokenBucket) take(n int, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.at.IsZero() {
		t.tokens += now.Sub(t.at).Seconds() * t.rate
	} else {
		t.tokens = t.rate
	}
	t.at = now
	if t.tokens > t.rate {
		t.tokens = t.rate
	}
	if t.tokens < float64(n) {
		return false
	}
	t.tokens -= float64(n)
	return true
}

func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); closeWrite(a); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); closeWrite(b); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// Capability is announced by agents that can join the private network.
const Capability = "mesh_v1"
