package backup

import (
	"context"
	"io"
	"os/exec"
)

// Host is what the executors give Backup: commands built the same way for Docker, LXC and VM.
type Host interface {
	// VolumeTarCmd streams the volume as tar.gz; VolumeUntarCmd wipes it and extracts tar.gz.
	VolumeTarCmd(ctx context.Context, workloadID, volume string) (*exec.Cmd, error)
	VolumeUntarCmd(ctx context.Context, workloadID, volume string) (*exec.Cmd, error)
	DumpCmd(ctx context.Context, workloadID, engine string) (*exec.Cmd, error)
	// RestoreDumpCmd replays a dump; stopFirst means the workload must be stopped around it.
	RestoreDumpCmd(ctx context.Context, workloadID, engine string) (cmd *exec.Cmd, stopFirst bool, err error)
	Stop(ctx context.Context, workloadID string) error
	Start(ctx context.Context, workloadID string) error
	// HookCmd runs argv inside the workload's container.
	HookCmd(ctx context.Context, workloadID string, argv []string) (*exec.Cmd, error)
	// VerifyDump restores a dump into a throwaway container of the engine and returns what it found.
	VerifyDump(ctx context.Context, workloadID, engine string, dump io.Reader) (string, error)
}
