package mesh

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type pairT struct {
	a, b *Mesh
	clk  *clock
}

// newPair joins two meshes through a relay that hands frames straight across.
func newPair(t *testing.T) *pairT {
	t.Helper()
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	var a, b *Mesh
	mk := func(peer **Mesh, self string) *Mesh {
		m, err := New(Config{StateDir: t.TempDir(), STUN: "127.0.0.1:9", now: clk.now,
			Relay: func(id string, data []byte) {
				if *peer != nil && id == (*peer).selfID {
					go (*peer).HandlePacket(self, data)
				}
			}})
		if err != nil {
			t.Fatal(err)
		}
		m.selfID = self
		t.Cleanup(m.Close)
		return m
	}
	a = mk(&b, "m-a")
	b = mk(&a, "m-b")
	return &pairT{a: a, b: b, clk: clk}
}

func peerOf(m *Mesh, ip string, candidates ...string) *agentv1.MeshPeer {
	pub := m.PublicKey()
	return &agentv1.MeshPeer{MachineId: m.selfID, PublicKey: pub[:], MeshIp: ip, Candidates: candidates}
}

func (p *pairT) apply(t *testing.T, aCands, bCands []string, bExports ...*agentv1.MeshExport) {
	t.Helper()
	if err := p.a.Apply(&agentv1.MeshUpdate{Enabled: true, SelfIp: "100.96.0.1", Peers: []*agentv1.MeshPeer{peerOf(p.b, "100.96.0.2", bCands...)}}); err != nil {
		t.Fatal(err)
	}
	if err := p.b.Apply(&agentv1.MeshUpdate{Enabled: true, SelfIp: "100.96.0.2", Peers: []*agentv1.MeshPeer{peerOf(p.a, "100.96.0.1", aCands...)}, Exports: bExports}); err != nil {
		t.Fatal(err)
	}
}

func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func roundTrip(t *testing.T, m *Mesh, peer string, port uint32) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := m.Dial(ctx, peer, port)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		return "", err
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func TestRelayCarriesTCPToAnExport(t *testing.T) {
	p := newPair(t)
	p.apply(t, nil, nil, &agentv1.MeshExport{Id: "e1", Port: 8080, HostTarget: echoServer(t), AllowedMachineIds: []string{"m-a"}})
	got, err := roundTrip(t, p.a, "m-b", 8080)
	if err != nil || got != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
	if path := p.a.Status().GetPaths()[0].GetPath(); path != "relay" {
		t.Fatalf("path %s, want relay", path)
	}
}

func TestExportRefusesAMachineItDoesNotName(t *testing.T) {
	p := newPair(t)
	p.apply(t, nil, nil, &agentv1.MeshExport{Id: "e1", Port: 8080, HostTarget: echoServer(t), AllowedMachineIds: []string{"m-other"}})
	if got, err := roundTrip(t, p.a, "m-b", 8080); err == nil {
		t.Fatalf("got %q through an export that does not admit m-a", got)
	}
}

func loopback(m *Mesh) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), m.port).String()
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSignedProbeSwitchesToDirectAndSilenceFallsBack(t *testing.T) {
	p := newPair(t)
	p.apply(t, nil, nil, &agentv1.MeshExport{Id: "e1", Port: 8080, HostTarget: echoServer(t), AllowedMachineIds: []string{"m-a"}})
	// Ports are known once the sockets are open; a second update hands out the candidates.
	p.apply(t, []string{loopback(p.a)}, []string{loopback(p.b)}, &agentv1.MeshExport{Id: "e1", Port: 8080, HostTarget: echoServer(t), AllowedMachineIds: []string{"m-a"}})
	p.a.probeAll()
	waitFor(t, "a direct path", func() bool { _, ok := p.a.directPath("m-b"); return ok })
	if got, err := roundTrip(t, p.a, "m-b", 8080); err != nil || got != "hello" {
		t.Fatalf("direct: got %q, %v", got, err)
	}
	st := p.a.Status().GetPaths()[0]
	if st.GetPath() != "direct" || st.GetEndpoint() != loopback(p.b) {
		t.Fatalf("status %v", st)
	}
	p.clk.add(directTimeout + time.Second)
	if _, ok := p.a.directPath("m-b"); ok {
		t.Fatal("a silent direct path must fall back to the relay")
	}
}

func TestProbeFromAStrangerIsIgnored(t *testing.T) {
	p := newPair(t)
	p.apply(t, nil, nil)
	stranger, _ := newPrivateKey()
	key, _ := pairKey(stranger, p.a.PublicKey())
	// Signed with the stranger's own pair key, but claiming to be m-b.
	raw := probe{kind: probePing, sender: p.b.PublicKey(), nonce: [16]byte{7}}.marshal(key)
	c, err := net.Dial("udp", loopback(p.a))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write(raw)
	time.Sleep(200 * time.Millisecond)
	if _, ok := p.a.peerAt(netip.MustParseAddrPort(c.LocalAddr().String())); ok {
		t.Fatal("an address placed by a forged probe")
	}
}

func TestUnsolicitedPongDoesNotMakeAPath(t *testing.T) {
	p := newPair(t)
	p.apply(t, nil, nil)
	key, _ := pairKey(p.b.priv, p.a.PublicKey())
	raw := probe{kind: probePong, sender: p.b.PublicKey(), nonce: [16]byte{9}}.marshal(key)
	c, _ := net.Dial("udp", loopback(p.a))
	defer c.Close()
	_, _ = c.Write(raw)
	time.Sleep(200 * time.Millisecond)
	if _, ok := p.a.directPath("m-b"); ok {
		t.Fatal("a pong nobody asked for switched the path")
	}
}

func TestDisableClosesTheNetwork(t *testing.T) {
	p := newPair(t)
	p.apply(t, nil, nil, &agentv1.MeshExport{Id: "e1", Port: 8080, HostTarget: echoServer(t), AllowedMachineIds: []string{"m-a"}})
	if err := p.a.Apply(&agentv1.MeshUpdate{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := roundTrip(t, p.a, "m-b", 8080); err == nil {
		t.Fatal("dialled a peer with the network off")
	}
}

func TestRelayBucketCapsBytes(t *testing.T) {
	var b tokenBucket
	b.setRate(1000)
	now := time.Unix(0, 0)
	if !b.take(800, now) || b.take(800, now) {
		t.Fatal("burst must be one second of rate")
	}
	if !b.take(800, now.Add(time.Second)) {
		t.Fatal("tokens must refill")
	}
}

func TestKeyPersists(t *testing.T) {
	dir := t.TempDir()
	a, _ := New(Config{StateDir: dir})
	b, _ := New(Config{StateDir: dir})
	if a.PublicKey() != b.PublicKey() {
		t.Fatal("the key changed across restarts")
	}
}
