package backup

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func TestEachJobRoutesToItsHandler(t *testing.T) {
	m, _, dir := newManager(t)
	init := m.Handle(context.Background(), &agentv1.BackupJob{JobId: "a", Op: &agentv1.BackupJob_Init{Init: &agentv1.RepoInit{Repo: localRepo()}}})
	if !init.Ok || !strings.Contains(init.DetailJson, `"location":"/srv/b/ownship/r1"`) {
		t.Fatalf("init: %+v", init)
	}
	forget := m.Handle(context.Background(), &agentv1.BackupJob{JobId: "b", Op: &agentv1.BackupJob_Forget{Forget: &agentv1.RepoForget{Repo: localRepo(), KeepArgs: []string{"--keep-daily", "7"}, Tags: []string{"source=s1"}, Prune: true}}})
	if !forget.Ok || !strings.Contains(calls(t, dir), "forget --json --host ownship --group-by tags --tag source=s1 --keep-daily 7\n") ||
		!strings.Contains(calls(t, dir), " prune") || forget.DetailJson != `{"kept":["aaaa1111"],"removed":["bbbb2222","cccc3333"]}` {
		t.Fatalf("forget: %+v\n%s", forget, calls(t, dir))
	}
	for _, bad := range []*agentv1.BackupJob{
		{JobId: "c", Op: &agentv1.BackupJob_Forget{Forget: &agentv1.RepoForget{Repo: localRepo(), Tags: []string{"source=s1"}}}},
		{JobId: "d", Op: &agentv1.BackupJob_Forget{Forget: &agentv1.RepoForget{Repo: localRepo(), KeepArgs: []string{"--keep-daily", "0"}, Tags: []string{"source=s1"}}}},
		{JobId: "e", Op: &agentv1.BackupJob_Forget{Forget: &agentv1.RepoForget{Repo: localRepo(), KeepArgs: []string{"--keep-daily", "7"}}}},
		{JobId: "f", Op: &agentv1.BackupJob_Copy{Copy: &agentv1.RepoCopy{From: localRepo(), To: localRepo()}}},
		{JobId: "g"},
	} {
		if res := m.Handle(context.Background(), bad); res.Ok || res.JobId != bad.GetJobId() {
			t.Errorf("accepted %v: %+v", bad, res)
		}
	}
}

func TestAPostgresRestoreTestLoadsTheDumpIntoAThrowawayEngine(t *testing.T) {
	m, h, dir := newManager(t)
	_ = os.WriteFile(filepath.Join(dir, "stdin"), []byte("create table x;"), 0o600)
	src := &agentv1.BackupSource{Kind: &agentv1.BackupSource_Database{Database: &agentv1.DatabaseSource{WorkloadId: "w1", Service: &agentv1.ServiceDump{Engine: "postgres"}}}}
	res := m.Handle(context.Background(), &agentv1.BackupJob{JobId: "v", Op: &agentv1.BackupJob_Verify{Verify: &agentv1.SnapshotVerify{Repo: localRepo(), SnapshotId: "abcdef12", Source: src}}})
	if !res.Ok || h.verified != "postgres:create table x;" || !strings.Contains(res.DetailJson, "3 tables") {
		t.Fatalf("verify: %+v %q", res, h.verified)
	}
}

func TestAGuestRestoreTestIsDestroyedEvenWhenItNeverBoots(t *testing.T) {
	m, _, dir := newManager(t)
	_ = os.WriteFile(filepath.Join(dir, "stdin"), []byte("vzdump"), 0o600)
	BootWait = 0
	defer func() { BootWait = 5 * 60e9 }()
	r := &recorder{answers: func(name string, args []string) string {
		switch {
		case name == "pvesh":
			return "echo 230"
		case name == "pct" && args[0] == "config":
			return "printf 'arch: amd64\nnet0: name=eth0,bridge=vmbr0\nnet1: name=eth1\n'"
		case name == "pct" && args[0] == "exec":
			return "false"
		case name == "pct" && args[0] == "restore":
			return "cat >/dev/null"
		}
		return "true"
	}}
	m.Guests.Command = r.command
	src := &agentv1.BackupSource{Kind: &agentv1.BackupSource_Guest{Guest: &agentv1.GuestSource{Vmid: 120, Kind: "lxc"}}}
	res := m.Handle(context.Background(), &agentv1.BackupJob{JobId: "v", Op: &agentv1.BackupJob_Verify{Verify: &agentv1.SnapshotVerify{Repo: localRepo(), SnapshotId: "abcdef12", Source: src}}})
	all := strings.Join(r.calls, "\n")
	if res.Ok || !strings.Contains(all, "pct destroy 230 --purge 1") {
		t.Fatalf("verify %+v\n%s", res, all)
	}
	if !strings.Contains(all, "pct restore 230 - --unique 1") || !strings.Contains(all, "pct set 230 --delete net0,net1") {
		t.Fatalf("the test guest kept its network or MACs:\n%s", all)
	}
}

func TestBrowsePagesThroughOneDirectory(t *testing.T) {
	m, _, _ := newManager(t)
	var got []*agentv1.SnapshotBrowseResult
	emit := func(e *agentv1.Event) error { got = append(got, e.GetSnapshotBrowseResult()); return nil }
	_ = m.Browse(context.Background(), &agentv1.SnapshotBrowse{RequestId: "q", Repo: localRepo(), SnapshotId: "abcdef12", Path: "/srv", Limit: 2}, emit)
	if len(got) != 1 || len(got[0].Entries) != 2 || got[0].Entries[0].Path != "/srv/a" || got[0].NextAfter != "/srv/b" {
		t.Fatalf("first page: %+v", got)
	}
	_ = m.Browse(context.Background(), &agentv1.SnapshotBrowse{RequestId: "q", Repo: localRepo(), SnapshotId: "abcdef12", Path: "/srv", Limit: 2, After: "/srv/b"}, emit)
	if len(got[1].Entries) != 1 || got[1].Entries[0].Path != "/srv/c" || got[1].NextAfter != "" {
		t.Fatalf("second page: %+v", got[1])
	}
}

func TestBrowseAndDownloadInsideAVolumeTar(t *testing.T) {
	m, _, dir := newManager(t)
	src := t.TempDir()
	_ = os.MkdirAll(filepath.Join(src, "conf"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "conf", "app.ini"), []byte("port=80"), 0o644)
	_ = os.WriteFile(filepath.Join(src, "top.txt"), []byte("t"), 0o644)
	tarball, err := exec.Command("tar", "cf", "-", "-C", src, ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "stdin"), tarball, 0o600)
	var res *agentv1.SnapshotBrowseResult
	_ = m.Browse(context.Background(), &agentv1.SnapshotBrowse{RequestId: "q", Repo: localRepo(), SnapshotId: "abcdef12", Path: "/data.tar"}, func(e *agentv1.Event) error {
		res = e.GetSnapshotBrowseResult()
		return nil
	})
	var paths []string
	for _, e := range res.Entries {
		paths = append(paths, e.Path+":"+e.Type)
	}
	if strings.Join(paths, " ") != "/data.tar/conf:dir /data.tar/top.txt:file" {
		t.Fatalf("listing: %v %s", paths, res.Error)
	}
	var data []byte
	eof := false
	_ = m.Download(context.Background(), &agentv1.SnapshotDownload{RequestId: "d", Repo: localRepo(), SnapshotId: "abcdef12", Path: "/data.tar/conf/app.ini"}, func(e *agentv1.Event) error {
		c := e.GetSnapshotChunk()
		data = append(data, c.GetData()...)
		if c.GetEof() {
			eof = c.GetError() == ""
		}
		return nil
	})
	if string(data) != "port=80" || !eof {
		t.Fatalf("download %q eof=%v", data, eof)
	}
}
