package inference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// Fronts runs one loopback router per model endpoint and remembers its port, so a tunnel's
// target is back after a restart. It also holds the keys, the counts and the runner.
type Fronts struct {
	Runner *Runner
	Keys   *KeySet
	Count  *Counter
	path   string
	bind   string

	mu sync.Mutex
	m  map[string]*front
}

type front struct {
	port     int
	endpoint string
	direct   *url.URL
	server   *http.Server
}

type savedFront struct {
	Port     int    `json:"port"`
	Endpoint string `json:"endpoint"`
	Direct   string `json:"direct"`
}

func OpenFronts(path, bind string, runner *Runner, keys *KeySet, count *Counter) *Fronts {
	if bind == "" {
		bind = "127.0.0.1"
	}
	f := &Fronts{Runner: runner, Keys: keys, Count: count, path: path, bind: bind, m: map[string]*front{}}
	saved := map[string]savedFront{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &saved)
	}
	for key, s := range saved {
		_, _ = f.ensure(key, s.Endpoint, s.Direct, s.Port)
	}
	return f
}

func (f *Fronts) Ensure(key, endpointID, direct string) (string, error) {
	u, err := f.ensure(key, endpointID, direct, 0)
	if err != nil {
		return "", err
	}
	f.save()
	return u, nil
}

func (f *Fronts) ensure(key, endpointID, direct string, port int) (string, error) {
	d, err := url.Parse(direct)
	if err != nil || d.Host == "" {
		return "", fmt.Errorf("inference router: bad target %q", direct)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.m[key]; ok && s.endpoint == endpointID {
		s.direct = d
		return f.url(s.port), nil
	} else if ok {
		_ = s.server.Close()
		delete(f.m, key)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(f.bind, fmt.Sprint(port)))
	if err != nil && port != 0 {
		ln, err = net.Listen("tcp", net.JoinHostPort(f.bind, "0"))
	}
	if err != nil {
		return "", fmt.Errorf("inference router: %w", err)
	}
	s := &front{port: ln.Addr().(*net.TCPAddr).Port, endpoint: endpointID, direct: d}
	h := NewRouter(f.Keys, f.Count, key, func() (Model, bool) {
		m, ok := f.Runner.Model(key)
		if !ok {
			return Model{}, false
		}
		f.mu.Lock()
		m.URL = s.direct
		f.mu.Unlock()
		return m, true
	})
	// No write timeout: streamed answers and image runs take minutes.
	s.server = &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() { _ = s.server.Serve(ln) }()
	f.m[key] = s
	return f.url(s.port), nil
}

func (f *Fronts) url(port int) string {
	host := f.bind
	if host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, fmt.Sprint(port))
}

func (f *Fronts) Drop(key string) {
	f.mu.Lock()
	s, ok := f.m[key]
	delete(f.m, key)
	f.mu.Unlock()
	if ok {
		_ = s.server.Close()
		f.save()
	}
}

func (f *Fronts) save() {
	if f.path == "" {
		return
	}
	f.mu.Lock()
	out := map[string]savedFront{}
	for k, s := range f.m {
		out[k] = savedFront{Port: s.port, Endpoint: s.endpoint, Direct: s.direct.String()}
	}
	f.mu.Unlock()
	b, err := json.Marshal(out)
	if err != nil {
		return
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, f.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(tmp)
	}
}

// Report is the minute's model states and counts; nil when there is nothing to say.
func (f *Fronts) Report(now time.Time) *agentv1.InferenceReport {
	minute := now.UTC().Truncate(time.Minute)
	models, usage := f.Runner.States(), f.Count.Flush(minute)
	if len(models) == 0 && len(usage) == 0 {
		return nil
	}
	return &agentv1.InferenceReport{Models: models, Usage: usage, MinuteUnix: minute.Unix()}
}

// Loop sends a report every minute until ctx ends.
func (f *Fronts) Loop(ctx context.Context, emit func(*agentv1.Event) error) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if rep := f.Report(now); rep != nil {
				_ = emit(&agentv1.Event{Payload: &agentv1.Event_InferenceReport{InferenceReport: rep}})
			}
		}
	}
}

func (f *Fronts) Run(ctx context.Context, run *agentv1.ModelRun) error { return f.Runner.Run(ctx, run) }

func (f *Fronts) Stop(ctx context.Context, stop *agentv1.ModelStop) error {
	err := f.Runner.Stop(ctx, stop)
	if err == nil {
		f.Drop(stop.GetWorkloadId())
	}
	return err
}

func (f *Fronts) ApplyKeys(keys *agentv1.InferenceKeys) bool { return f.Keys.Apply(keys) }
