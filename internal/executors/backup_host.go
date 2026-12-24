package executors

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"

	"github.com/ownship/agent/internal/backup"
)

var imageRefRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$`)

// scratchCmd runs script in a fresh container of container's image with no network.
func scratchCmd(ctx context.Context, eng *Engine, container string, env []string, script string) (*exec.Cmd, error) {
	out, err := eng.Cmd(ctx, "inspect", "--format", "{{.Config.Image}}", container).Output()
	image := strings.TrimSpace(string(out))
	if err != nil || !imageRefRe.MatchString(image) {
		return nil, fmt.Errorf("can't read the database's image")
	}
	var id [4]byte
	_, _ = rand.Read(id[:])
	args := []string{"run", "--rm", "-i", "--network", "none", "--name", "backup-verify-" + hex.EncodeToString(id[:])}
	for _, e := range env {
		args = append(args, "-e", e)
	}
	args = append(args, "--entrypoint", "sh", image, "-c", script)
	return eng.Cmd(ctx, args...), nil
}

// SetBackups lets deploys restore Backup's restore points before a workload first starts.
func (d *Deployer) SetBackups(m *backup.Manager) { d.backups = m }

// BackupHost gives Backup the volume, dump and hook commands of this machine's orchestrator.
func (d *Deployer) BackupHost() backup.Host { return backupHost{d} }

type backupHost struct{ d *Deployer }

func (h backupHost) VolumeTarCmd(ctx context.Context, wl, volume string) (*exec.Cmd, error) {
	return h.d.orch.VolumeTarCmd(ctx, wl, volume)
}

func (h backupHost) VolumeUntarCmd(ctx context.Context, wl, volume string) (*exec.Cmd, error) {
	return h.d.orch.VolumeUntarCmd(ctx, wl, volume)
}

func (h backupHost) DumpCmd(ctx context.Context, wl, engine string) (*exec.Cmd, error) {
	e, ok := engineBackups[engine]
	if !ok || e.dumpScript == "" {
		return nil, fmt.Errorf("no dump support for engine %q", engine)
	}
	return h.d.orch.AppExecCmd(ctx, wl, e.dumpScript)
}

func (h backupHost) RestoreDumpCmd(ctx context.Context, wl, engine string) (*exec.Cmd, bool, error) {
	e, ok := engineBackups[engine]
	if !ok {
		return nil, false, fmt.Errorf("no restore support for engine %q", engine)
	}
	if e.restoreVolumeFile != "" {
		cmd, err := h.d.orch.VolumeWriteFileCmd(ctx, wl, "data", e.restoreVolumeFile)
		return cmd, true, err
	}
	cmd, err := h.d.orch.AppExecCmd(ctx, wl, e.restoreScript)
	return cmd, false, err
}

// Stop is a planned stop, so the app monitor doesn't report it as an outage.
func (h backupHost) Stop(ctx context.Context, wl string) error {
	h.d.appmon.Pause(wl)
	if err := h.d.orch.Stop(ctx, wl); err != nil {
		h.d.appmon.Resume(wl)
		return err
	}
	return nil
}

func (h backupHost) Start(ctx context.Context, wl string) error {
	defer h.d.appmon.Resume(wl)
	return h.d.orch.Start(ctx, wl)
}

func (h backupHost) HookCmd(ctx context.Context, wl string, argv []string) (*exec.Cmd, error) {
	full, err := h.d.orch.ExecArgs(ctx, wl, argv, false)
	if err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, full[0], full[1:]...), nil
}

// VerifyDump loads the dump into a scratch copy of the database and reports what it holds.
func (h backupHost) VerifyDump(ctx context.Context, wl, engine string, dump io.Reader) (string, error) {
	e, ok := engineBackups[engine]
	if !ok || e.verifyScript == "" {
		return "", fmt.Errorf("no restore test for engine %q", engine)
	}
	cmd, err := h.d.orch.ScratchCmd(ctx, wl, e.verifyEnv, e.verifyScript)
	if err != nil {
		return "", err
	}
	cmd.Stdin = dump
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("the dump did not load: %s", firstLine(string(out), err))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return strings.TrimSpace(lines[len(lines)-1]), nil
}
