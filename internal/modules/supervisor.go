package modules

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const (
	defaultMinBackoff = time.Second
	defaultMaxBackoff = time.Minute
	// A run this long counts as healthy, so the next crash restarts quickly again.
	healthyRun = time.Minute
	stopGrace  = 10 * time.Second
)

type supervisor struct {
	spec   Spec
	cancel context.CancelFunc
	done   chan struct{}
}

func (s *supervisor) stop() {
	s.cancel()
	<-s.done
}

// start runs the binary until stopped, restarting it with a doubling backoff when it exits.
func (h *Host) start(s Spec, path string) *supervisor {
	ctx, cancel := context.WithCancel(context.Background())
	sup := &supervisor{spec: s, cancel: cancel, done: make(chan struct{})}
	minB, maxB := h.MinBackoff, h.MaxBackoff
	if minB <= 0 {
		minB = defaultMinBackoff
	}
	if maxB <= 0 {
		maxB = defaultMaxBackoff
	}
	log := h.Log
	if log == nil {
		log = slog.Default()
	}
	go func() {
		defer close(sup.done)
		backoff := minB
		for {
			began := time.Now()
			err := run(ctx, path)
			if ctx.Err() != nil {
				return
			}
			if time.Since(began) >= healthyRun {
				backoff = minB
			}
			log.Warn("module exited; restarting", "module", s.Name, "version", s.Version, "err", err, "in", backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, maxB)
		}
	}()
	return sup
}

// run starts the module in its own directory with no inherited environment, so the agent's
// token path and secrets never reach it; a stop sends SIGTERM, then SIGKILL after the grace.
func run(ctx context.Context, path string) error {
	cmd := exec.CommandContext(ctx, path)
	cmd.Dir = filepath.Dir(path)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + filepath.Dir(path)}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = stopGrace
	return cmd.Run()
}
