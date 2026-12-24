package access

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func get(t *testing.T, u string, hdr map[string]string) int {
	t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestGuardsRestoreAfterRestart(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer app.Close()
	path := filepath.Join(t.TempDir(), "guards.json")
	pol := &agentv1.AccessPolicy{Protected: true, OrgId: "o", Rules: []*agentv1.AccessRule{{PathPrefix: "/", Org: true}}}
	g := OpenGuards(path, "", "", nil)
	u, err := g.Ensure("w1", "ep1", pol, app.URL)
	if err != nil {
		t.Fatal(err)
	}
	if code := get(t, u+"/", nil); code != 401 {
		t.Fatalf("protected got %d", code)
	}
	g.Drop("other")
	g.mu.Lock()
	g.m["w1"].server.Close()
	g.mu.Unlock()

	restored := OpenGuards(path, "", "", nil)
	if !restored.Has("w1") {
		t.Fatal("the guard was not restored")
	}
	again, _ := restored.Ensure("w1", "ep1", pol, app.URL)
	if again != u {
		t.Fatalf("the port moved from %s to %s; the tunnel would point nowhere", u, again)
	}
	if code := get(t, again+"/", nil); code != 401 {
		t.Fatalf("restored guard let an anonymous request through: %d", code)
	}
	pol.Protected = false
	restored.Ensure("w1", "ep1", pol, app.URL)
	if code := get(t, again+"/", nil); code != 204 {
		t.Fatalf("an updated policy is not applied: %d", code)
	}
	restored.Drop("w1")
	if restored.Has("w1") || strings.Contains(mustRead(t, path), "w1") {
		t.Fatal("drop kept the guard")
	}
}

func TestReportAggregatesAndCapsDenials(t *testing.T) {
	r := NewReporter()
	for i := 0; i < 250; i++ {
		r.Record(Decision{EndpointID: "e", Subject: "anonymous", Path: "/x"})
	}
	r.Record(Decision{EndpointID: "e", Subject: "user:u", Allowed: true})
	r.Record(Decision{EndpointID: "e", Subject: "user:u", Allowed: true})
	rep := r.Flush()
	if len(rep.GetDenials()) != maxDenials {
		t.Fatalf("denials not capped: %d", len(rep.GetDenials()))
	}
	got := map[string]uint32{}
	for _, c := range rep.GetCounts() {
		got[c.GetSubject()] = c.GetCount()
	}
	if got["anonymous"] != 250 || got["user:u"] != 2 {
		t.Fatalf("counts %v", got)
	}
	if r.Flush() != nil {
		t.Fatal("a second flush repeats the report")
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, _ := os.ReadFile(p)
	return string(b)
}
