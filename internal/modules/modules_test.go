package modules

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fixture struct {
	host  *Host
	priv  ed25519.PrivateKey
	srv   *httptest.Server
	mu    sync.Mutex
	files map[string][]byte
	hits  map[string]int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{priv: priv, files: map[string][]byte{}, hits: map[string]int{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits[r.URL.Path]++
		data, ok := f.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(f.srv.Close)
	u, _ := url.Parse(f.srv.URL)
	f.host = &Host{
		Dir:         t.TempDir(),
		Key:         pub,
		AllowedHost: u.Host,
		Client:      f.srv.Client(),
		MinBackoff:  20 * time.Millisecond,
		MaxBackoff:  40 * time.Millisecond,
	}
	t.Cleanup(f.host.Stop)
	return f
}

// publish serves a script module and returns its spec, signed for name and version.
func (f *fixture) publish(name, version, script string) Spec {
	data := []byte("#!/bin/sh\n" + script + "\n")
	path := "/modules/" + name + "/" + version
	f.mu.Lock()
	f.files[path] = data
	f.mu.Unlock()
	sig := ed25519.Sign(f.priv, SignedMessage(name, version, data))
	return Spec{Name: name, Version: version, URL: f.srv.URL + path, Signature: base64.StdEncoding.EncodeToString(sig)}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestInstallsVerifiesAndRuns(t *testing.T) {
	f := newFixture(t)
	t.Setenv("AGENT_TOKEN_PATH", "/secret")
	spec := f.publish("watch", "1.0.0", "env > env.txt; exec sleep 30")
	if err := f.host.Sync(context.Background(), []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	if got := f.host.Running(); got["watch"] != "1.0.0" {
		t.Fatalf("running = %v", got)
	}
	envFile := filepath.Join(f.host.Dir, "watch", "1.0.0", "env.txt")
	waitFor(t, "the module to start", func() bool { data, _ := os.ReadFile(envFile); return len(data) > 0 })
	env, _ := os.ReadFile(envFile)
	if strings.Contains(string(env), "AGENT_") || strings.Contains(string(env), "OWNSHIP") {
		t.Fatalf("module inherited the agent's environment:\n%s", env)
	}
}

func TestRefusesWhatDoesNotVerify(t *testing.T) {
	f := newFixture(t)
	good := f.publish("watch", "1.0.0", "exec sleep 30")

	forged := good
	forged.Signature = f.publish("watch", "1.0.1", "exec sleep 30").Signature
	// An agent release signature covers version + "\n" + binary: it must not pass as a module.
	data := f.files["/modules/watch/1.0.0"]
	release := ed25519.Sign(f.priv, append([]byte("1.0.0\n"), data...))
	asRelease := good
	asRelease.Signature = base64.StdEncoding.EncodeToString(release)
	otherName := good
	otherName.Name = "other"

	for _, s := range []Spec{forged, asRelease, otherName} {
		if err := f.host.Sync(context.Background(), []Spec{s}); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("%s %s: err = %v", s.Name, s.Signature[:8], err)
		}
		if len(f.host.Running()) != 0 || exists(f.host.binPath(s)) {
			t.Fatalf("%s: an unverified binary was installed or started", s.Name)
		}
	}
}

func TestRefusesOtherHostsAndNames(t *testing.T) {
	f := newFixture(t)
	good := f.publish("watch", "1.0.0", "exec sleep 30")
	bad := []Spec{
		{Name: "watch", Version: "1.0.0", URL: strings.Replace(good.URL, "https://", "http://", 1), Signature: good.Signature},
		{Name: "watch", Version: "1.0.0", URL: "https://evil.example/modules/watch/1.0.0", Signature: good.Signature},
		{Name: "../etc", Version: "1.0.0", URL: good.URL, Signature: good.Signature},
		{Name: "watch", Version: "../../x", URL: good.URL, Signature: good.Signature},
	}
	for _, s := range bad {
		if err := f.host.Sync(context.Background(), []Spec{s}); err == nil {
			t.Fatalf("accepted %+v", s)
		}
	}
	if len(f.hits) != 0 {
		t.Fatalf("fetched %v", f.hits)
	}
}

func TestUpgradesStopsAndRemoves(t *testing.T) {
	f := newFixture(t)
	v1 := f.publish("watch", "1.0.0", "exec sleep 30")
	v2 := f.publish("watch", "1.1.0", "exec sleep 30")
	ctx := context.Background()
	if err := f.host.Sync(ctx, []Spec{v1}); err != nil {
		t.Fatal(err)
	}
	if err := f.host.Sync(ctx, []Spec{v2}); err != nil {
		t.Fatal(err)
	}
	if got := f.host.Running()["watch"]; got != "1.1.0" {
		t.Fatalf("running %q", got)
	}
	if exists(filepath.Join(f.host.Dir, "watch", "1.0.0")) {
		t.Fatal("the old version was kept")
	}
	// A failed upgrade keeps the running version.
	broken := f.publish("watch", "1.2.0", "exec sleep 30")
	broken.Signature = v1.Signature
	if err := f.host.Sync(ctx, []Spec{broken}); err == nil {
		t.Fatal("a bad upgrade was accepted")
	}
	if got := f.host.Running()["watch"]; got != "1.1.0" {
		t.Fatalf("running %q after a failed upgrade", got)
	}
	if err := f.host.Sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.host.Running()) != 0 || exists(filepath.Join(f.host.Dir, "watch")) {
		t.Fatal("a removed module is still there")
	}
}

func TestReinstallsATamperedBinary(t *testing.T) {
	f := newFixture(t)
	spec := f.publish("watch", "1.0.0", "exec sleep 30")
	ctx := context.Background()
	if err := f.host.Sync(ctx, []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	f.host.Stop()
	if err := os.WriteFile(f.host.binPath(spec), []byte("#!/bin/sh\necho owned\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.host.Sync(ctx, []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(f.host.binPath(spec))
	if strings.Contains(string(data), "owned") {
		t.Fatal("the tampered binary was kept")
	}
	if f.hits["/modules/watch/1.0.0"] != 2 {
		t.Fatalf("downloads = %d", f.hits["/modules/watch/1.0.0"])
	}
}

func TestRestartsACrashedModule(t *testing.T) {
	f := newFixture(t)
	spec := f.publish("watch", "1.0.0", "echo run >> runs.txt; exit 1")
	if err := f.host.Sync(context.Background(), []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	runs := filepath.Join(f.host.Dir, "watch", "1.0.0", "runs.txt")
	waitFor(t, "three runs", func() bool {
		data, _ := os.ReadFile(runs)
		return strings.Count(string(data), "run") >= 3
	})
}
