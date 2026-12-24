package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func take(m *Manager, src *agentv1.BackupSource, pre, post []string) *agentv1.BackupJobResult {
	t := &agentv1.BackupTake{Repo: localRepo(), Source: src, Tags: []string{"source=s1"}}
	if pre != nil {
		t.Pre = &agentv1.HookCommand{WorkloadId: "w1", Argv: pre}
	}
	if post != nil {
		t.Post = &agentv1.HookCommand{WorkloadId: "w1", Argv: post}
	}
	return m.Handle(context.Background(), &agentv1.BackupJob{JobId: "j1", Op: &agentv1.BackupJob_Take{Take: t}})
}

func TestAVolumeIsStoredAsAPlainTar(t *testing.T) {
	m, h, dir := newManager(t)
	h.tar = "printf hello | gzip"
	res := take(m, volumeSrc(), nil, nil)
	if !res.Ok || res.SnapshotId != "abcdef12" || res.BytesAdded != 3 {
		t.Fatalf("take: %+v", res)
	}
	stored, _ := os.ReadFile(filepath.Join(dir, "stdin"))
	if string(stored) != "hello" {
		t.Fatalf("restic got %q, want the gunzipped tar", stored)
	}
	if c := calls(t, dir); !strings.Contains(c, "--stdin-filename data.tar") || !strings.Contains(c, "--tag source=s1") {
		t.Fatalf("argv: %s", c)
	}
}

func TestADatabaseUsesTheEngineDump(t *testing.T) {
	m, h, dir := newManager(t)
	h.dump = "printf 'create table x;'"
	src := &agentv1.BackupSource{Kind: &agentv1.BackupSource_Database{Database: &agentv1.DatabaseSource{WorkloadId: "w1", Service: &agentv1.ServiceDump{Engine: "postgres"}}}}
	if res := take(m, src, nil, nil); !res.Ok {
		t.Fatal(res.Error)
	}
	stored, _ := os.ReadFile(filepath.Join(dir, "stdin"))
	if string(stored) != "create table x;" || !strings.Contains(calls(t, dir), "--stdin-filename postgres.dump") {
		t.Fatalf("stored %q", stored)
	}
}

func TestHostPathsOutsideTheAllowedTreesAreRefused(t *testing.T) {
	m, _, _ := newManager(t)
	tok := t.TempDir()
	m.DenyPaths = []string{tok}
	link := filepath.Join(t.TempDir(), "x")
	if err := os.Symlink("/proc", link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/proc", "/proc/1", "/etc/../proc", link, tok, "/", "relative"} {
		src := &agentv1.BackupSource{Kind: &agentv1.BackupSource_HostPath{HostPath: p}}
		if res := take(m, src, nil, nil); res.Ok || !strings.Contains(res.Error, "refusing") && !strings.Contains(res.Error, "absolute") {
			t.Errorf("%s: %+v", p, res)
		}
	}
	ok := &agentv1.BackupSource{Kind: &agentv1.BackupSource_HostPath{HostPath: t.TempDir()}}
	if res := take(m, ok, nil, nil); !res.Ok {
		t.Fatalf("an allowed path failed: %s", res.Error)
	}
}

func TestAFailingPreHookCancelsTheTakeAndStillRunsPost(t *testing.T) {
	m, h, dir := newManager(t)
	h.tar = "printf x | gzip"
	h.failPre = true
	res := take(m, volumeSrc(), []string{"pre"}, []string{"post"})
	if res.Ok || !strings.Contains(res.Error, "pre-backup") {
		t.Fatalf("want a pre-backup failure, got %+v", res)
	}
	if strings.Contains(calls(t, dir), "backup") {
		t.Fatal("the take ran after a failed pre hook")
	}
	if len(h.hooks) != 2 || h.hooks[1] != "post" {
		t.Fatalf("hooks run: %v", h.hooks)
	}
}

func TestASourceThatFailsAfterUploadLeavesNoSnapshot(t *testing.T) {
	m, h, dir := newManager(t)
	h.tar = "printf x | gzip; echo 'disk read error' >&2; exit 3"
	res := take(m, volumeSrc(), nil, nil)
	if res.Ok || !strings.Contains(res.Error, "disk read error") {
		t.Fatalf("want the source's error, got %+v", res)
	}
	if !strings.Contains(calls(t, dir), "forget abcdef12") {
		t.Fatalf("the half snapshot was kept: %s", calls(t, dir))
	}
}

func TestAGuestRestoreNeverOverwritesAnotherGuest(t *testing.T) {
	m, _, _ := newManager(t)
	_ = os.MkdirAll(filepath.Join(m.Guests.ConfDir, "lxc"), 0o755)
	_ = os.WriteFile(filepath.Join(m.Guests.ConfDir, "lxc", "150.conf"), nil, 0o644)
	src := &agentv1.BackupSource{Kind: &agentv1.BackupSource_Guest{Guest: &agentv1.GuestSource{Vmid: 120, Kind: "lxc"}}}
	target := &agentv1.BackupSource{Kind: &agentv1.BackupSource_Guest{Guest: &agentv1.GuestSource{Vmid: 150, Kind: "lxc"}}}
	repo, _ := m.Opener.Open(context.Background(), localRepo())
	defer repo.Close()
	for _, inPlace := range []bool{false, true} {
		if err := m.Restore(context.Background(), repo, "abcdef12", src, target, nil, inPlace); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("inPlace=%v: %v", inPlace, err)
		}
	}
}

func TestAVolumeRestoreReplacesItWithTheWorkloadStopped(t *testing.T) {
	m, h, dir := newManager(t)
	_ = os.WriteFile(filepath.Join(dir, "stdin"), []byte("tarbytes"), 0o600)
	repo, _ := m.Opener.Open(context.Background(), localRepo())
	defer repo.Close()
	if err := m.Restore(context.Background(), repo, "abcdef12", volumeSrc(), nil, nil, true); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(h.sinkFile)
	if string(got) != "tarbytes" || len(h.stopped) != 1 || len(h.started) != 1 {
		t.Fatalf("sink %q stopped %v started %v", got, h.stopped, h.started)
	}
	if err := m.Restore(context.Background(), repo, "abcdef12", volumeSrc(), nil, nil, false); err == nil {
		t.Fatal("a restore without a target or in_place must be refused")
	}
	if err := m.Restore(context.Background(), repo, "abcdef12", volumeSrc(), nil, []string{"/data.tar/x"}, true); err == nil {
		t.Fatal("single files of a volume are downloaded, not restored over it")
	}
}
