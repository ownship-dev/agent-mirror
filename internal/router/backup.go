package router

import (
	"context"
	"time"

	"github.com/ownship/agent/internal/backup"
	"github.com/ownship/agent/internal/executors"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// BackupRunner is internal/backup's Manager; an interface so the router tests can fake it.
type BackupRunner interface {
	Handle(ctx context.Context, job *agentv1.BackupJob) *agentv1.BackupJobResult
	Browse(ctx context.Context, cmd *agentv1.SnapshotBrowse, emit backup.Emit) error
	Download(ctx context.Context, cmd *agentv1.SnapshotDownload, emit backup.Emit) error
	Credit(c *agentv1.SnapshotDownloadCredit)
}

// A whole guest can take hours, so jobs get far longer than commandTimeout.
var backupJobTimeout = 12 * time.Hour

// handleBackup runs a Backup command; false means cmd is not one.
func (r *Router) handleBackup(ctx context.Context, cmd *agentv1.Command, emit executors.Emit) bool {
	switch p := cmd.GetPayload().(type) {
	case *agentv1.Command_BackupJob:
		res := &agentv1.BackupJobResult{JobId: p.BackupJob.GetJobId(), Error: "this agent can't run backups"}
		if r.Backup != nil {
			c, cancel := context.WithTimeout(ctx, backupJobTimeout)
			res = r.Backup.Handle(c, p.BackupJob)
			cancel()
		}
		_ = emit(&agentv1.Event{Payload: &agentv1.Event_BackupJobResult{BackupJobResult: res}})
	case *agentv1.Command_SnapshotBrowse:
		if r.Backup == nil {
			_ = emit(&agentv1.Event{Payload: &agentv1.Event_SnapshotBrowseResult{SnapshotBrowseResult: &agentv1.SnapshotBrowseResult{
				RequestId: p.SnapshotBrowse.GetRequestId(), Error: "this agent can't browse backups",
			}}})
			return true
		}
		c, cancel := context.WithTimeout(ctx, 5*time.Minute)
		_ = r.Backup.Browse(c, p.SnapshotBrowse, backup.Emit(emit))
		cancel()
	case *agentv1.Command_SnapshotDownload:
		if r.Backup == nil {
			_ = emit(&agentv1.Event{Payload: &agentv1.Event_SnapshotChunk{SnapshotChunk: &agentv1.SnapshotChunk{
				RequestId: p.SnapshotDownload.GetRequestId(), Eof: true, Error: "this agent can't read backups",
			}}})
			return true
		}
		c, cancel := context.WithTimeout(ctx, 6*time.Hour)
		_ = r.Backup.Download(c, p.SnapshotDownload, backup.Emit(emit))
		cancel()
	case *agentv1.Command_SnapshotDownloadCredit:
		if r.Backup != nil {
			r.Backup.Credit(p.SnapshotDownloadCredit)
		}
	default:
		return false
	}
	return true
}

// backupWorkload is the workload a job reads or writes, so it waits for that workload's deploys.
func backupWorkload(job *agentv1.BackupJob) string {
	var src *agentv1.BackupSource
	switch op := job.GetOp().(type) {
	case *agentv1.BackupJob_Take:
		src = op.Take.GetSource()
	case *agentv1.BackupJob_Restore:
		src = op.Restore.GetTarget()
		if src == nil {
			src = op.Restore.GetSource()
		}
	}
	if v := src.GetVolume(); v != nil {
		return v.GetWorkloadId()
	}
	return src.GetDatabase().GetWorkloadId()
}
