package edge

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// sink collects what the agent would send the gateway, acking every data frame like an edge.
type sink struct {
	mu     sync.Mutex
	frames []*agentv1.EdgeStream
	s      *Server
}

func (k *sink) emit(ev *agentv1.Event) error {
	f := ev.GetEdgeStream()
	k.mu.Lock()
	k.frames = append(k.frames, f)
	k.mu.Unlock()
	if f.GetSeq() > 0 {
		go k.s.Handle(context.Background(), &agentv1.EdgeStream{StreamId: f.GetStreamId(), Acked: f.GetSeq()})
	}
	return nil
}

func (k *sink) data(id string) (string, bool, string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var b bytes.Buffer
	eof, errMsg := false, ""
	for _, f := range k.frames {
		if f.GetStreamId() != id {
			continue
		}
		b.Write(f.GetData())
		eof = eof || f.GetEof() || f.GetAbort()
		if f.GetError() != "" {
			errMsg = f.GetError()
		}
	}
	return b.String(), eof, errMsg
}

func newServer(t *testing.T) (*Server, *sink) {
	s := Open(t.TempDir())
	k := &sink{s: s}
	s.SetEmit(k.emit)
	return s, k
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}

func TestHTTPStreamReachesTheRouteTarget(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello "+r.Host)
	}))
	defer app.Close()
	s, k := newServer(t)
	if err := s.Set("wl", "ep-1", app.URL, "", ""); err != nil {
		t.Fatal(err)
	}
	req := "GET / HTTP/1.1\r\nHost: shop.ownship.app\r\nConnection: close\r\n\r\n"
	s.Handle(context.Background(), &agentv1.EdgeStream{StreamId: "s1", EndpointId: "ep-1", Kind: agentv1.EdgeStreamKind_EDGE_STREAM_KIND_HTTP, Seq: 1, Data: []byte(req)})
	waitFor(t, func() bool { _, eof, _ := k.data("s1"); return eof })
	body, _, _ := k.data("s1")
	if !strings.Contains(body, "200 OK") || !strings.Contains(body, "hello shop.ownship.app") {
		t.Fatalf("response %q", body)
	}
}

func TestTCPAndUDPGoStraightToTheWorkload(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = io.Copy(c, c)
			c.Close()
		}
	}()
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		n, addr, err := pc.ReadFrom(buf)
		if err == nil {
			_, _ = pc.WriteTo(append([]byte("pong:"), buf[:n]...), addr)
		}
	}()
	s, k := newServer(t)
	if err := s.Set("wl", "ep-1", "", ln.Addr().String(), pc.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s.Handle(ctx, &agentv1.EdgeStream{StreamId: "t", EndpointId: "ep-1", Kind: agentv1.EdgeStreamKind_EDGE_STREAM_KIND_TCP, Seq: 1, Data: []byte("abc")})
	s.Handle(ctx, &agentv1.EdgeStream{StreamId: "t", Seq: 2, Eof: true})
	s.Handle(ctx, &agentv1.EdgeStream{StreamId: "u", EndpointId: "ep-1", Kind: agentv1.EdgeStreamKind_EDGE_STREAM_KIND_UDP, Seq: 1, Data: []byte("ping")})
	waitFor(t, func() bool { b, _, _ := k.data("t"); return b == "abc" })
	waitFor(t, func() bool { b, _, _ := k.data("u"); return b == "pong:ping" })
}

func TestRefusesAnEndpointThatIsNotOnTheEdge(t *testing.T) {
	s, k := newServer(t)
	_ = s.Set("wl", "ep-1", "", "127.0.0.1:1", "")
	s.Handle(context.Background(), &agentv1.EdgeStream{StreamId: "x", EndpointId: "ep-2", Kind: agentv1.EdgeStreamKind_EDGE_STREAM_KIND_TCP, Seq: 1})
	// ep-1 has no HTTP route either.
	s.Handle(context.Background(), &agentv1.EdgeStream{StreamId: "y", EndpointId: "ep-1", Kind: agentv1.EdgeStreamKind_EDGE_STREAM_KIND_HTTP, Seq: 1})
	for _, id := range []string{"x", "y"} {
		if _, _, msg := k.data(id); msg != "this endpoint is not on the edge" {
			t.Errorf("%s: %q", id, msg)
		}
	}
	s.Drop("wl")
	if s.Has("wl") {
		t.Fatal("dropped route still there")
	}
}

func TestRoutesSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	s := Open(dir)
	_ = s.Set("wl", "ep-1", "http://10.0.0.5:8080", "10.0.0.5:22", "")
	again := Open(dir)
	if n, a := again.target("ep-1", agentv1.EdgeStreamKind_EDGE_STREAM_KIND_HTTP); n != "tcp" || a != "10.0.0.5:8080" {
		t.Fatalf("http %s %s", n, a)
	}
	if _, a := again.target("ep-1", agentv1.EdgeStreamKind_EDGE_STREAM_KIND_TCP); a != "10.0.0.5:22" {
		t.Fatalf("tcp %s", a)
	}
	// A key moved to another endpoint id forgets the old one.
	_ = again.Set("wl", "ep-9", "http://10.0.0.5:8080", "", "")
	if _, a := again.target("ep-1", agentv1.EdgeStreamKind_EDGE_STREAM_KIND_HTTP); a != "" {
		t.Fatal("old endpoint id still routed")
	}
}

func TestWaitsForCreditBeforeRunningAhead(t *testing.T) {
	big := strings.Repeat("x", chunkBytes*(Window+10))
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = io.WriteString(c, big)
			c.Close()
		}
	}()
	s := Open(t.TempDir())
	var mu sync.Mutex
	var max uint64
	s.SetEmit(func(ev *agentv1.Event) error {
		mu.Lock()
		if q := ev.GetEdgeStream().GetSeq(); q > max {
			max = q
		}
		mu.Unlock()
		return nil
	})
	_ = s.Set("wl", "ep-1", "", ln.Addr().String(), "")
	s.Handle(context.Background(), &agentv1.EdgeStream{StreamId: "c", EndpointId: "ep-1", Kind: agentv1.EdgeStreamKind_EDGE_STREAM_KIND_TCP, Seq: 1})
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	got := max
	mu.Unlock()
	if got != Window {
		t.Fatalf("sent %d frames without credit, want %d", got, Window)
	}
	s.Handle(context.Background(), &agentv1.EdgeStream{StreamId: "c", Acked: Window})
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return max > Window })
}
