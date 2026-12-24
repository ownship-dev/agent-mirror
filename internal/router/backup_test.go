package router

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/ownship/agent/internal/backup"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

type fakeBackups struct {
	jobs    []string
	credits []uint32
}

func (f *fakeBackups) Handle(_ context.Context, job *agentv1.BackupJob) *agentv1.BackupJobResult {
	f.jobs = append(f.jobs, job.GetJobId())
	return &agentv1.BackupJobResult{JobId: job.GetJobId(), Ok: true, SnapshotId: "abcdef12"}
}
func (f *fakeBackups) Browse(context.Context, *agentv1.SnapshotBrowse, backup.Emit) error { return nil }
func (f *fakeBackups) Download(context.Context, *agentv1.SnapshotDownload, backup.Emit) error {
	return nil
}
func (f *fakeBackups) Credit(c *agentv1.SnapshotDownloadCredit) {
	f.credits = append(f.credits, c.GetChunks())
}

func TestBackupJobsAreAnsweredWithTheirResult(t *testing.T) {
	r := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var got []*agentv1.BackupJobResult
	emit := func(e *agentv1.Event) error {
		if res := e.GetBackupJobResult(); res != nil {
			got = append(got, res)
		}
		return nil
	}
	job := &agentv1.Command{Id: "c1", Payload: &agentv1.Command_BackupJob{BackupJob: &agentv1.BackupJob{JobId: "j1"}}}
	r.Handle(context.Background(), job, emit)
	if len(got) != 1 || got[0].GetOk() || got[0].GetError() == "" {
		t.Fatalf("an agent without backups must refuse: %+v", got)
	}
	f := &fakeBackups{}
	r.Backup = f
	job.Id = "c2"
	r.Handle(context.Background(), job, emit)
	r.Handle(context.Background(), &agentv1.Command{Id: "c3", Payload: &agentv1.Command_SnapshotDownloadCredit{SnapshotDownloadCredit: &agentv1.SnapshotDownloadCredit{RequestId: "d", Chunks: 8}}}, emit)
	if len(got) != 2 || !got[1].GetOk() || got[1].GetSnapshotId() != "abcdef12" || len(f.credits) != 1 {
		t.Fatalf("results %+v credits %v", got, f.credits)
	}
}

func TestABackupOfAVolumeWaitsForItsWorkload(t *testing.T) {
	take := &agentv1.Command{Payload: &agentv1.Command_BackupJob{BackupJob: &agentv1.BackupJob{Op: &agentv1.BackupJob_Take{Take: &agentv1.BackupTake{
		Source: &agentv1.BackupSource{Kind: &agentv1.BackupSource_Volume{Volume: &agentv1.VolumeSource{WorkloadId: "w1", VolumeName: "data"}}},
	}}}}}
	if workloadKey(take) != "w1" {
		t.Fatalf("key %q", workloadKey(take))
	}
	host := &agentv1.Command{Payload: &agentv1.Command_BackupJob{BackupJob: &agentv1.BackupJob{Op: &agentv1.BackupJob_Take{Take: &agentv1.BackupTake{
		Source: &agentv1.BackupSource{Kind: &agentv1.BackupSource_HostPath{HostPath: "/etc"}},
	}}}}}
	if workloadKey(host) != "" {
		t.Fatal("a host path holds no workload lock")
	}
}
