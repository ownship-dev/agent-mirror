package endpoint

import (
	"context"
	"strings"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

type fakeInference struct{ *calls }

func (f fakeInference) Ensure(key, endpointID, direct string) (string, error) {
	f.add("front %s %s -> %s", key, endpointID, direct)
	return "http://127.0.0.1:8100", nil
}
func (f fakeInference) Drop(key string) { f.add("unfront %s", key) }

func TestInferenceRouterSitsBehindTheGuard(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, fakeTS{calls: c}, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	m.SetGuards(fakeGuards{c})
	m.SetInference(fakeInference{c})
	_, err := m.Apply(context.Background(), "wl1", &agentv1.EndpointSpec{Id: "ep1", Cloudflare: cf, Access: protected, Inference: true},
		"http://10.0.0.9:8000", nil, func(agentv1.LogStream, string) {}, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if !contains(c.log, "front wl1 ep1 -> http://10.0.0.9:8000") || !contains(c.log, "guard wl1 ep1 -> http://127.0.0.1:8100") {
		t.Fatalf("calls = %v", c.log)
	}
	if !contains(c.log, "cf route app.example.com t1 dns=true -> http://127.0.0.1:7000") {
		t.Fatalf("the route skipped the guard: %v", c.log)
	}
}

func TestInferenceWithoutAccessRoutesToTheRouter(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, fakeTS{calls: c}, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	m.SetInference(fakeInference{c})
	_, err := m.Apply(context.Background(), "wl1", &agentv1.EndpointSpec{Id: "ep1", Cloudflare: cf, Inference: true},
		"http://10.0.0.9:8000", nil, func(agentv1.LogStream, string) {}, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if !contains(c.log, "cf route app.example.com t1 dns=true -> http://127.0.0.1:8100") {
		t.Fatalf("calls = %v", c.log)
	}
}

func TestInferenceNeedsTheRouterOnTheAgent(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, nil, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	_, err := m.Apply(context.Background(), "wl1", &agentv1.EndpointSpec{Id: "ep1", Cloudflare: cf, Inference: true},
		"http://10.0.0.9:8000", nil, func(agentv1.LogStream, string) {}, func(string) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "Inference") {
		t.Fatalf("a model was exposed without its key check: %v", err)
	}
}

func TestRemoveDropsTheRouter(t *testing.T) {
	c := &calls{}
	m := New(fakeCF{c}, nil, nil, fakeWaker{calls: c}, fakeBal{calls: c}, nil)
	m.SetInference(fakeInference{c})
	_ = m.Remove(context.Background(), "wl1", &agentv1.EndpointSpec{Id: "ep1", Inference: true})
	if !contains(c.log, "unfront wl1") {
		t.Fatalf("calls = %v", c.log)
	}
}
