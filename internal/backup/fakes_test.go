package backup

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// storeRestic keeps what a take read from stdin and plays it back on dump.
func storeRestic(t *testing.T) (*Restic, string) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
D=` + dir + `
echo "$*" >> $D/calls
[ -f $D/fail ] && { echo "boom" >&2; exit 1; }
case " $* " in
  *" backup "*" --stdin "*) cat > $D/stdin; echo '{"message_type":"summary","snapshot_id":"abcdef12","total_bytes_processed":5,"data_added":3,"total_files_processed":1}';;
  *" backup "*) echo '{"message_type":"summary","snapshot_id":"abcdef34","total_bytes_processed":9,"data_added":9,"total_files_processed":2}';;
  *" forget "*) echo '[{"tags":["source=s1"],"keep":[{"id":"aaaa1111"}],"remove":[{"id":"bbbb2222"},{"id":"cccc3333"}]}]';;
  *" dump "*) cat $D/stdin;;
  *" ls "*) printf '%s\n' '{"struct_type":"snapshot"}' '{"struct_type":"node","path":"/srv","type":"dir"}' '{"struct_type":"node","path":"/srv/a","type":"file","size":1}' '{"struct_type":"node","path":"/srv/b","type":"file","size":2}' '{"struct_type":"node","path":"/srv/c","type":"dir"}' '{"struct_type":"node","path":"/srv/c/d","type":"file"}';;
esac
`
	p := filepath.Join(dir, "restic")
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Restic{Path: p, CacheDir: dir}, dir
}

func calls(t *testing.T, dir string) string {
	b, _ := os.ReadFile(filepath.Join(dir, "calls"))
	return string(b)
}

type fakeHost struct {
	mu       sync.Mutex
	tar      string // shell producing the volume's tar.gz
	dump     string
	sinkFile string
	hooks    []string
	failPre  bool
	stopped  []string
	started  []string
	verified string
}

func sh(ctx context.Context, script string) *exec.Cmd {
	return exec.CommandContext(ctx, "sh", "-c", script)
}

func (h *fakeHost) VolumeTarCmd(ctx context.Context, _, _ string) (*exec.Cmd, error) {
	return sh(ctx, h.tar), nil
}
func (h *fakeHost) VolumeUntarCmd(ctx context.Context, _, _ string) (*exec.Cmd, error) {
	return sh(ctx, "gunzip > "+h.sinkFile), nil
}
func (h *fakeHost) DumpCmd(ctx context.Context, _, _ string) (*exec.Cmd, error) {
	return sh(ctx, h.dump), nil
}
func (h *fakeHost) RestoreDumpCmd(ctx context.Context, _, _ string) (*exec.Cmd, bool, error) {
	return sh(ctx, "cat > "+h.sinkFile), false, nil
}
func (h *fakeHost) Stop(_ context.Context, wl string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopped = append(h.stopped, wl)
	return nil
}
func (h *fakeHost) Start(_ context.Context, wl string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.started = append(h.started, wl)
	return nil
}
func (h *fakeHost) HookCmd(ctx context.Context, _ string, argv []string) (*exec.Cmd, error) {
	h.mu.Lock()
	h.hooks = append(h.hooks, strings.Join(argv, " "))
	h.mu.Unlock()
	if h.failPre && argv[0] == "pre" {
		return sh(ctx, "echo locked >&2; exit 1"), nil
	}
	return sh(ctx, "true"), nil
}
func (h *fakeHost) VerifyDump(_ context.Context, _, engine string, dump io.Reader) (string, error) {
	b, _ := io.ReadAll(dump)
	h.verified = engine + ":" + string(b)
	return "3 tables", nil
}

func newManager(t *testing.T) (*Manager, *fakeHost, string) {
	r, dir := storeRestic(t)
	h := &fakeHost{sinkFile: filepath.Join(dir, "sink")}
	o := NewOpener(t.TempDir(), "https://gateway.example")
	return &Manager{Restic: r, Opener: o, Host: h, Guests: &Guests{ConfDir: t.TempDir(), Command: exec.CommandContext}}, h, dir
}

func localRepo() *agentv1.BackupRepo {
	return &agentv1.BackupRepo{Id: "r1", Password: []byte("p"), Target: &agentv1.BackupRepo_LocalPath{LocalPath: "/srv/b"}}
}

func volumeSrc() *agentv1.BackupSource {
	return &agentv1.BackupSource{Kind: &agentv1.BackupSource_Volume{Volume: &agentv1.VolumeSource{WorkloadId: "w1", VolumeName: "data"}}}
}
