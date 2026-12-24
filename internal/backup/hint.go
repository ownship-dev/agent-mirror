package backup

import (
	"context"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// RestoreVolume writes a volume's restore point before its workload first starts, so it needs
// no stop; a migration or failover deploy sends these as restic RestoreHints.
func (m *Manager) RestoreVolume(ctx context.Context, p *agentv1.BackupRepo, snapshot, workloadID, volume string) error {
	src := &agentv1.BackupSource{Kind: &agentv1.BackupSource_Volume{Volume: &agentv1.VolumeSource{WorkloadId: workloadID, VolumeName: volume}}}
	name, err := stdinName(src)
	if err != nil {
		return err
	}
	if !snapRe.MatchString(snapshot) {
		return errInvalidSnapshot
	}
	if _, err := m.restic(ctx); err != nil {
		return err
	}
	unlock := Lock(p.GetId())
	defer unlock()
	repo, err := m.Opener.Open(ctx, p)
	if err != nil {
		return err
	}
	defer repo.Close()
	sink, err := m.Host.VolumeUntarCmd(ctx, workloadID, volume)
	if err != nil {
		return err
	}
	return m.dumpInto(ctx, repo, snapshot, name, sink, true)
}
