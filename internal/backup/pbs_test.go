package backup

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// recorder answers the Proxmox tools from a table and keeps argv and env.
type recorder struct {
	mu      sync.Mutex
	calls   []string
	answers func(name string, args []string) string
}

func (r *recorder) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	r.mu.Lock()
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	r.mu.Unlock()
	return exec.CommandContext(ctx, "sh", "-c", r.answers(name, args))
}

func pbsRepo() *agentv1.BackupRepo {
	key := make([]byte, 32)
	return &agentv1.BackupRepo{Id: "p1", Password: key, Target: &agentv1.BackupRepo_Pbs{Pbs: &agentv1.PbsTarget{
		Server: "pbs.lan", Datastore: "main", TokenId: "backup@pbs!ownship", TokenSecret: "tok-secret", Namespace: "home",
	}}}
}

func pbsManager(t *testing.T, r *recorder) *Manager {
	m, _, _ := newManager(t)
	_ = os.MkdirAll(filepath.Join(m.Guests.ConfDir, "qemu-server"), 0o755)
	_ = os.WriteFile(filepath.Join(m.Guests.ConfDir, "qemu-server", "101.conf"), nil, 0o644)
	m.PBS = &PBS{StorageDir: t.TempDir(), WorkDir: t.TempDir(), Command: r.command, Available: func() bool { return true }}
	return m
}

func TestPBSGuestBackupRegistersTheStorageOnceAndKeepsSecretsOffArgv(t *testing.T) {
	statusOK := false
	r := &recorder{answers: func(name string, args []string) string {
		switch {
		case name == "pvesm" && args[0] == "status":
			if statusOK {
				return "true"
			}
			return "false"
		case name == "pvesm":
			statusOK = true
			return "true"
		case name == "proxmox-backup-client":
			return `echo '[{"backup-type":"vm","backup-id":"101","backup-time":1766570000,"size":42}]'`
		}
		return "true"
	}}
	m := pbsManager(t, r)
	src := &agentv1.BackupSource{Kind: &agentv1.BackupSource_Guest{Guest: &agentv1.GuestSource{Vmid: 101, Kind: "vm"}}}
	for i := 0; i < 2; i++ {
		res := m.Handle(context.Background(), &agentv1.BackupJob{JobId: "j", Op: &agentv1.BackupJob_Take{Take: &agentv1.BackupTake{Repo: pbsRepo(), Source: src, Tags: []string{"source=s1"}}}})
		if !res.Ok || res.SnapshotId != "vm/101/2025-12-24T09:53:20Z" {
			t.Fatalf("take %d: %+v", i, res)
		}
	}
	all := strings.Join(r.calls, "\n")
	if strings.Count(all, "pvesm add pbs ownship-pbs-p1") != 1 || strings.Count(all, "pvesm set ownship-pbs-p1") != 1 {
		t.Fatalf("storage registration:\n%s", all)
	}
	if strings.Contains(all, "tok-secret") {
		t.Fatal("the token secret reached argv")
	}
	st, err := os.Stat(filepath.Join(m.PBS.StorageDir, "ownship-pbs-p1.pw"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("pw file: %v %v", st, err)
	}
	if !strings.Contains(all, "vzdump 101 --storage ownship-pbs-p1 --mode snapshot") {
		t.Fatalf("vzdump call:\n%s", all)
	}
}

func TestPBSRefusesWhatItCannotHold(t *testing.T) {
	r := &recorder{answers: func(string, []string) string { return "true" }}
	m := pbsManager(t, r)
	res := m.Handle(context.Background(), &agentv1.BackupJob{JobId: "j", Op: &agentv1.BackupJob_Take{Take: &agentv1.BackupTake{Repo: pbsRepo(), Source: volumeSrc()}}})
	if res.Ok || !strings.Contains(res.Error, "whole guests and host paths") {
		t.Fatalf("a volume to PBS: %+v", res)
	}
	m.PBS.Available = func() bool { return false }
	res = m.Handle(context.Background(), &agentv1.BackupJob{JobId: "j", Op: &agentv1.BackupJob_Check{Check: &agentv1.RepoCheck{Repo: pbsRepo()}}})
	if res.Ok || res.Error != ErrPBSUnavailable {
		t.Fatalf("PBS on a host without it: %+v", res)
	}
}
