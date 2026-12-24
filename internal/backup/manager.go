package backup

import (
	"context"
	"fmt"
	"sync"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// Manager runs Backup's jobs on this machine.
type Manager struct {
	Restic *Restic
	Opener *Opener
	Host   Host
	Guests *Guests
	PBS    *PBS
	// DenyPaths are host paths never backed up, such as the agent's token directory.
	DenyPaths []string
	// BinDir caches the restic binary; Restic is fetched into it on first use.
	BinDir string

	resticMu  sync.Mutex
	downloads downloads
}

func (m *Manager) restic(ctx context.Context) (*Restic, error) {
	m.resticMu.Lock()
	defer m.resticMu.Unlock()
	if m.Restic == nil {
		r, err := Ensure(ctx, m.BinDir)
		if err != nil {
			return nil, err
		}
		m.Restic = r
	}
	return m.Restic, nil
}

// runHook runs a pre or post command in the workload; nil runs nothing.
func (m *Manager) runHook(ctx context.Context, h *agentv1.HookCommand) error {
	if h == nil || len(h.GetArgv()) == 0 {
		return nil
	}
	timeout := time.Duration(h.GetTimeoutSeconds()) * time.Second
	if timeout <= 0 || timeout > 30*time.Minute {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd, err := m.Host.HookCmd(ctx, h.GetWorkloadId(), h.GetArgv())
	if err != nil {
		return err
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("hook %s: %s", h.GetArgv()[0], firstLine(string(out), err))
	}
	return nil
}
