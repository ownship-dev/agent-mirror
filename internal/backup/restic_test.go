package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func bz2(t *testing.T, content string) []byte {
	t.Helper()
	cmd := exec.Command("bzip2", "-c")
	cmd.Stdin = strings.NewReader(content)
	out, err := cmd.Output()
	if err != nil {
		t.Skip("bzip2 not installed")
	}
	return out
}

func TestEnsureRefusesAMismatchAndCachesAGoodBinary(t *testing.T) {
	good := bz2(t, "#!/bin/sh\necho restic\n")
	sum := sha256.Sum256(good)
	want := hex.EncodeToString(sum[:])
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("evil")) }))
	defer bad.Close()
	hits := 0
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++; _, _ = w.Write(good) }))
	defer ok.Close()
	dir := t.TempDir()

	if _, err := ensureFrom(context.Background(), dir, "amd64", want, []string{bad.URL + "/%s/%s"}, bad.Client()); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("want a checksum refusal, got %v", err)
	}
	r, err := ensureFrom(context.Background(), dir, "amd64", want, []string{bad.URL + "/%s/%s", ok.URL + "/%s/%s"}, ok.Client())
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(r.Path).Output()
	if err != nil || strings.TrimSpace(string(out)) != "restic" {
		t.Fatalf("installed binary does not run: %v %q", err, out)
	}
	if _, err := ensureFrom(context.Background(), dir, "amd64", want, []string{ok.URL + "/%s/%s"}, ok.Client()); err != nil || hits != 1 {
		t.Fatalf("want the cached binary, hits=%d err=%v", hits, err)
	}
}

// fakeRestic records its argv and env, so tests see exactly what restic would get.
func fakeRestic(t *testing.T) (*Restic, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	script := "#!/bin/sh\n{ echo ARGS \"$@\"; env; echo END; } >> " + log + "\ncat >/dev/null\n"
	path := filepath.Join(dir, "restic")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Restic{Path: path, CacheDir: dir}, log
}

func TestThePasswordNeverReachesArgvOrEnv(t *testing.T) {
	r, log := fakeRestic(t)
	o := NewOpener(t.TempDir(), "https://gateway.example")
	repo, err := o.Open(context.Background(), &agentv1.BackupRepo{
		Id: "r1", Password: []byte("s3cret-pass"),
		Target: &agentv1.BackupRepo_S3{S3: &agentv1.S3Target{Endpoint: "https://s3.example", Bucket: "b", AccessKeyId: "AK", SecretAccessKey: "SK"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	if _, err := r.Run(context.Background(), repo, nil, "snapshots", "--json"); err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(log)
	if bytes.Contains(calls, []byte("s3cret-pass")) {
		t.Fatal("the password reached argv or env")
	}
	if !bytes.Contains(calls, []byte("RESTIC_PASSWORD_FILE=")) || !bytes.Contains(calls, []byte("--retry-lock 10m")) {
		t.Fatalf("missing password file or lock wait:\n%s", calls)
	}
	st, err := os.Stat(repo.PasswordFile)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("password file mode: %v %v", st, err)
	}
	pw, _ := os.ReadFile(repo.PasswordFile)
	if string(pw) != "s3cret-pass" {
		t.Fatal("password file content")
	}
	repo.Close()
	if _, err := os.Stat(repo.PasswordFile); !os.IsNotExist(err) {
		t.Fatal("Close must remove the password file")
	}
}

func TestRepositoryURLs(t *testing.T) {
	o := NewOpener(t.TempDir(), "https://gateway.example")
	var mounts [][]string
	o.Mount = func(_ context.Context, args ...string) error { mounts = append(mounts, args); return nil }
	o.Unmount = func(string) error { return nil }
	cases := []struct {
		repo *agentv1.BackupRepo
		url  string
	}{
		{&agentv1.BackupRepo{Target: &agentv1.BackupRepo_S3{S3: &agentv1.S3Target{Endpoint: "https://s3.example:9000", Bucket: "bk", ForcePathStyle: true}}}, "s3:https://s3.example:9000/bk/ownship/r1"},
		{&agentv1.BackupRepo{Target: &agentv1.BackupRepo_LocalPath{LocalPath: "/srv/backups/"}}, "/srv/backups/ownship/r1"},
		{&agentv1.BackupRepo{Target: &agentv1.BackupRepo_S3{S3: &agentv1.S3Target{Bucket: "buddy", RelayToken: "tok"}}}, "s3:http://gateway.example/buddy/ownship/r1"},
	}
	for _, c := range cases {
		c.repo.Id, c.repo.Password = "r1", []byte("p")
		r, err := o.Open(context.Background(), c.repo)
		if err != nil {
			t.Fatal(err)
		}
		if r.URL != c.url {
			t.Errorf("got %s, want %s", r.URL, c.url)
		}
		r.Close()
	}
	nfs, err := o.Open(context.Background(), &agentv1.BackupRepo{Id: "r2", Password: []byte("p"), Target: &agentv1.BackupRepo_Nfs{Nfs: &agentv1.NetShare{Server: "nas.lan", Share: "/export/b", Options: "vers=4"}}})
	if err != nil {
		t.Fatal(err)
	}
	nfs.Close()
	if len(mounts) != 1 || strings.Join(mounts[0], " ") != "-t nfs nas.lan:/export/b "+filepath.Join(o.WorkDir, "mnt", "r2")+" -o vers=4" {
		t.Fatalf("mount args: %v", mounts)
	}
	for _, bad := range []*agentv1.BackupRepo{
		{Id: "r3", Password: []byte("p"), Target: &agentv1.BackupRepo_LocalPath{LocalPath: "relative"}},
		{Id: "r3", Password: []byte("p"), Target: &agentv1.BackupRepo_Nfs{Nfs: &agentv1.NetShare{Server: "-oexec", Share: "/x"}}},
		{Id: "r3", Password: []byte("p"), Target: &agentv1.BackupRepo_Smb{Smb: &agentv1.NetShare{Server: "nas", Share: "x", Options: "a;b"}}},
		{Id: "../x", Password: []byte("p"), Target: &agentv1.BackupRepo_LocalPath{LocalPath: "/srv"}},
		{Id: "r3", Target: &agentv1.BackupRepo_LocalPath{LocalPath: "/srv"}},
	} {
		if _, err := o.Open(context.Background(), bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestLockSerialisesOneRepositoryOnly(t *testing.T) {
	var mu sync.Mutex
	inside := map[string]int{}
	max := map[string]int{}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		id := []string{"a", "b"}[i%2]
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := Lock(id)
			mu.Lock()
			inside[id]++
			if inside[id] > max[id] {
				max[id] = inside[id]
			}
			mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			mu.Lock()
			inside[id]--
			mu.Unlock()
			unlock()
		}()
	}
	wg.Wait()
	if max["a"] != 1 || max["b"] != 1 {
		t.Fatalf("concurrent runs on one repository: %v", max)
	}
}

func TestRelayProxyAddsTheTokenAndOnlyReachesTheControlPlane(t *testing.T) {
	var got http.Header
	var gotPath string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotPath = r.Header.Clone(), r.URL.RequestURI()
		w.WriteHeader(204)
	}))
	defer upstream.Close()
	cp, _ := url.Parse(upstream.URL)
	h := relayHandler(cp, "tok-1", upstream.Client().Transport)

	req := httptest.NewRequest("PUT", "http://"+cp.Host+"/bucket/ownship/r1/data/ab?x=1", strings.NewReader("chunk"))
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 signed")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 204 || got.Get(relayHeader) != "tok-1" || got.Get("Authorization") != "AWS4-HMAC-SHA256 signed" || gotPath != "/bucket/ownship/r1/data/ab?x=1" {
		t.Fatalf("forwarded %d %v %s", rec.Code, got, gotPath)
	}

	other := httptest.NewRequest("GET", "http://169.254.169.254/latest", nil)
	other.RemoteAddr = "127.0.0.1:5555"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, other)
	if rec.Code != 403 {
		t.Fatalf("a request for another host got %d", rec.Code)
	}
	remote := httptest.NewRequest("GET", "http://"+cp.Host+"/x", nil)
	remote.RemoteAddr = "10.0.0.5:5555"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, remote)
	if rec.Code != 403 {
		t.Fatalf("a non-loopback client got %d", rec.Code)
	}
}
