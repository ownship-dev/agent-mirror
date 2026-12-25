// Package edge carries connections from Ownship's own edge to an endpoint on this machine. Each
// EdgeStream is one client connection, framed and credited over the control-plane socket.
package edge

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

const (
	// Frames in flight each way before waiting for credit; must match the gateway's EDGE_WINDOW.
	Window     = 32
	chunkBytes = 32 << 10
	idle       = 5 * time.Minute
	udpIdle    = 2 * time.Minute
	maxStreams = 1024
	// Capability is announced in the hello.
	Capability = "edge_v1"
)

// Route is where one endpoint's edge traffic goes: HTTP to the same target as a tunnel route,
// raw TCP and UDP straight to the workload.
type Route struct {
	HTTP string `json:"http,omitempty"`
	TCP  string `json:"tcp,omitempty"`
	UDP  string `json:"udp,omitempty"`
}

type Emit func(*agentv1.Event) error

type Server struct {
	path string
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	emit atomic.Value

	mu      sync.Mutex
	routes  map[string]Route  // by endpoint id
	keys    map[string]string // workload key -> endpoint id
	streams map[string]*stream
}

type stream struct {
	in     chan *agentv1.EdgeStream
	cancel context.CancelFunc
	acked  atomic.Uint64
	credit chan struct{}
}

type saved struct {
	Routes map[string]Route  `json:"routes"`
	Keys   map[string]string `json:"keys"`
}

// Open loads the routes saved in dir, so streams work again after a restart without a redeploy.
func Open(dir string) *Server {
	s := &Server{
		path:    filepath.Join(dir, "edge-routes.json"),
		dial:    (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		routes:  map[string]Route{},
		keys:    map[string]string{},
		streams: map[string]*stream{},
	}
	if b, err := os.ReadFile(s.path); err == nil {
		var v saved
		if json.Unmarshal(b, &v) == nil && v.Routes != nil && v.Keys != nil {
			s.routes, s.keys = v.Routes, v.Keys
		}
	}
	return s
}

func (s *Server) SetEmit(e Emit) { s.emit.Store(e) }

// Set routes endpointID's edge traffic; httpTarget is a URL, tcp and udp are host:port or empty.
func (s *Server) Set(key, endpointID, httpTarget, tcp, udp string) error {
	r := Route{TCP: tcp, UDP: udp}
	if httpTarget != "" {
		u, err := url.Parse(httpTarget)
		if err != nil || u.Host == "" {
			return errors.New("edge: bad HTTP target")
		}
		r.HTTP = u.Host
		if u.Port() == "" {
			r.HTTP = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	s.mu.Lock()
	if old, ok := s.keys[key]; ok && old != endpointID {
		delete(s.routes, old)
	}
	s.keys[key] = endpointID
	s.routes[endpointID] = r
	err := s.saveLocked()
	s.mu.Unlock()
	return err
}

// Drop stops edge traffic for a workload key; open streams of it end.
func (s *Server) Drop(key string) {
	s.mu.Lock()
	id, ok := s.keys[key]
	if ok {
		delete(s.keys, key)
		delete(s.routes, id)
		_ = s.saveLocked()
	}
	s.mu.Unlock()
}

func (s *Server) Has(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.keys[key]
	return ok
}

func (s *Server) saveLocked() error {
	b, err := json.Marshal(saved{Routes: s.routes, Keys: s.keys})
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Server) send(f *agentv1.EdgeStream) error {
	emit, _ := s.emit.Load().(Emit)
	if emit == nil {
		return errors.New("no stream")
	}
	return emit(&agentv1.Event{Payload: &agentv1.Event_EdgeStream{EdgeStream: f}})
}

func (s *Server) fail(id, msg string) {
	_ = s.send(&agentv1.EdgeStream{StreamId: id, Abort: true, Error: msg})
}

// Handle runs in wire order and never blocks; the gateway's credit window bounds each stream.
func (s *Server) Handle(ctx context.Context, f *agentv1.EdgeStream) {
	id := f.GetStreamId()
	if id == "" {
		return
	}
	if f.GetEndpointId() != "" && f.GetSeq() == 1 {
		s.open(ctx, f)
		return
	}
	s.mu.Lock()
	st := s.streams[id]
	s.mu.Unlock()
	if st == nil {
		return
	}
	if f.GetAbort() {
		st.cancel()
		return
	}
	if a := f.GetAcked(); a > st.acked.Load() {
		st.acked.Store(a)
		select {
		case st.credit <- struct{}{}:
		default:
		}
	}
	if f.GetSeq() == 0 {
		return
	}
	select {
	case st.in <- f:
	default:
		// The other side overran its window, so byte order can't be trusted.
		st.cancel()
	}
}

func (s *Server) target(endpointID string, kind agentv1.EdgeStreamKind) (network, addr string) {
	s.mu.Lock()
	r, ok := s.routes[endpointID]
	s.mu.Unlock()
	if !ok {
		return "", ""
	}
	switch kind {
	case agentv1.EdgeStreamKind_EDGE_STREAM_KIND_HTTP:
		return "tcp", r.HTTP
	case agentv1.EdgeStreamKind_EDGE_STREAM_KIND_TCP:
		return "tcp", r.TCP
	case agentv1.EdgeStreamKind_EDGE_STREAM_KIND_UDP:
		return "udp", r.UDP
	}
	return "", ""
}

func (s *Server) open(ctx context.Context, first *agentv1.EdgeStream) {
	id := first.GetStreamId()
	network, addr := s.target(first.GetEndpointId(), first.GetKind())
	if addr == "" {
		s.fail(id, "this endpoint is not on the edge")
		return
	}
	sctx, cancel := context.WithCancel(ctx)
	st := &stream{in: make(chan *agentv1.EdgeStream, Window+8), cancel: cancel, credit: make(chan struct{}, 1)}
	s.mu.Lock()
	_, dup := s.streams[id]
	full := len(s.streams) >= maxStreams
	if !dup && !full {
		s.streams[id] = st
	}
	s.mu.Unlock()
	if dup {
		cancel()
		return
	}
	if full {
		cancel()
		s.fail(id, "too many edge connections")
		return
	}
	st.in <- first
	go s.run(sctx, id, network, addr, st)
}

func (s *Server) run(ctx context.Context, id, network, addr string, st *stream) {
	defer func() {
		st.cancel()
		s.mu.Lock()
		delete(s.streams, id)
		s.mu.Unlock()
	}()
	conn, err := s.dial(ctx, network, addr)
	if err != nil {
		s.fail(id, "the app did not answer")
		return
	}
	defer conn.Close()
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	timeout := idle
	if network == "udp" {
		timeout = udpIdle
	}
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	touch := func() { last.Store(time.Now().UnixNano()) }

	// Client to app: frames in order, each acked once written.
	go func() {
		var consumed uint64
		for {
			select {
			case <-ctx.Done():
				return
			case f := <-st.in:
				touch()
				if d := f.GetData(); len(d) > 0 {
					if _, err := conn.Write(d); err != nil {
						st.cancel()
						return
					}
				}
				consumed = f.GetSeq()
				_ = s.send(&agentv1.EdgeStream{StreamId: id, Acked: consumed})
				if f.GetEof() {
					if c, ok := conn.(interface{ CloseWrite() error }); ok {
						_ = c.CloseWrite()
					}
				}
			}
		}
	}()

	// Idle streams end, so a vanished client never holds a connection forever.
	go func() {
		t := time.NewTicker(timeout / 4)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if time.Since(time.Unix(0, last.Load())) > timeout {
					st.cancel()
					return
				}
			}
		}
	}()

	// App to client: frames numbered, at most Window ahead of what the edge acked.
	buf := make([]byte, chunkBytes)
	var seq uint64
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			touch()
			for seq >= st.acked.Load()+Window {
				select {
				case <-ctx.Done():
					return
				case <-st.credit:
				case <-time.After(time.Second):
				}
			}
			seq++
			data := append([]byte(nil), buf[:n]...)
			if s.send(&agentv1.EdgeStream{StreamId: id, Seq: seq, Data: data}) != nil {
				return
			}
		}
		if err != nil {
			if ctx.Err() == nil {
				seq++
				_ = s.send(&agentv1.EdgeStream{StreamId: id, Seq: seq, Eof: true})
			}
			return
		}
	}
}
