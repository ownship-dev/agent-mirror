package fleet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

const (
	applyTimeout = time.Hour
	scrubTimeout = time.Minute
	// Output is sent in chunks no larger than this, flushed at least this often.
	chunkBytes = 16 << 10
	chunkEvery = 250 * time.Millisecond
)

var aptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a"}

// Names apt itself printed; checked anyway, since they become argv.
var debPackage = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*(:[a-z0-9]+)?$`)

// A pool name as zpool allows it; checked against the reported pools as well.
var rpmPackage = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+.-]*$`)

var poolName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.:-]*$`)

// streamFunc runs a command writing stdout and stderr to w; tests replace it.
type streamFunc func(ctx context.Context, env []string, w io.Writer, name string, args ...string) error

func streamCommand(ctx context.Context, env []string, w io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), append([]string{"LANG=C", "LC_ALL=C"}, env...)...)
	cmd.Stdout, cmd.Stderr = w, w
	return cmd.Run()
}

var errBusy = errors.New("another Fleet run is in progress on this machine")

func (c *Collector) begin() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return false
	}
	c.running = true
	return true
}

func (c *Collector) end() {
	c.mu.Lock()
	c.running = false
	c.mu.Unlock()
}

// Apply upgrades the host's packages, streaming the output, and reboots only when asked and needed.
func (c *Collector) Apply(ctx context.Context, req *agentv1.FleetApplyUpdates, emit func(*agentv1.Event) error) {
	res := &agentv1.FleetRunResult{RunId: req.GetRunId()}
	defer func() { _ = emit(&agentv1.Event{Payload: &agentv1.Event_FleetRunResult{FleetRunResult: res}}) }()
	if !c.begin() {
		res.Error = errBusy.Error()
		return
	}
	defer c.end()
	ctx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()

	w := newChunker(req.GetRunId(), emit)
	defer w.Close()
	step := func(env []string, name string, args ...string) error {
		fmt.Fprintf(w, "$ %s %s\n", name, strings.Join(args, " "))
		return c.stream(ctx, env, w, name, args...)
	}

	var before, after int
	var err error
	switch {
	case c.look("apt-get"):
		before, after, err = c.applyApt(ctx, req.GetSecurityOnly(), req.GetPackages(), step)
	case c.look("dnf"):
		before, after, err = c.applyDnf(ctx, req.GetSecurityOnly(), req.GetPackages(), step)
	default:
		err = errors.New("this host has neither apt nor dnf")
	}
	if before > after {
		res.PackagesChanged = uint32(before - after)
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = int32(ee.ExitCode())
		}
		res.Error = clip(err.Error())
		fmt.Fprintf(w, "\nFailed: %s\n", res.Error)
		return
	}
	res.Ok = true
	if req.GetReboot() && c.needsReboot(ctx) {
		fmt.Fprintln(w, "\nA reboot is needed: rebooting in 60 seconds.")
		if err := step(nil, "shutdown", "-r", "+1", "Ownship Fleet: rebooting after updates"); err != nil {
			res.Error = "updated, but the reboot could not be scheduled: " + clip(err.Error())
			return
		}
		res.RebootScheduled = true
	} else {
		fmt.Fprintln(w, "\nDone.")
	}
}

func (c *Collector) applyApt(ctx context.Context, securityOnly bool, only []string, step func([]string, string, ...string) error) (int, int, error) {
	if err := step(aptEnv, "apt-get", "update"); err != nil {
		return 0, 0, err
	}
	pending, err := c.aptPending(ctx, false)
	if err != nil {
		return 0, 0, err
	}
	before := len(pending)
	confold := []string{"-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
	if securityOnly || len(only) > 0 {
		want := wanted(only)
		var names []string
		for _, p := range pending {
			if (!securityOnly || p.Security) && (want == nil || want[p.Name]) && debPackage.MatchString(p.Name) {
				names = append(names, p.Name)
			}
		}
		if len(names) == 0 {
			return before, before, nil
		}
		args := append(append([]string{"install", "--only-upgrade"}, confold...), names...)
		err = step(aptEnv, "apt-get", args...)
	} else {
		// Proxmox needs dist-upgrade: a plain upgrade holds back its kernel and pve packages.
		err = step(aptEnv, "apt-get", append([]string{"dist-upgrade"}, confold...)...)
	}
	after := before
	if left, lerr := c.aptPending(ctx, false); lerr == nil {
		after = len(left)
	}
	return before, after, err
}

func (c *Collector) applyDnf(ctx context.Context, securityOnly bool, only []string, step func([]string, string, ...string) error) (int, int, error) {
	pending, err := c.dnfPending(ctx)
	if err != nil {
		return 0, 0, err
	}
	args := []string{"-y", "upgrade"}
	if securityOnly {
		args = append(args, "--security")
	}
	// Named packages are taken only from what is pending, so nothing outside the list can be installed.
	if want := wanted(only); want != nil {
		var names []string
		for _, p := range pending {
			if want[p.Name] && rpmPackage.MatchString(p.Name) {
				names = append(names, p.Name)
			}
		}
		if len(names) == 0 {
			return len(pending), len(pending), nil
		}
		args = append(append(args, "--"), names...)
	}
	err = step(nil, "dnf", args...)
	after := len(pending)
	if left, lerr := c.dnfPending(ctx); lerr == nil {
		after = len(left)
	}
	return len(pending), after, err
}

// The packages a run is limited to, or nil for every pending package.
func wanted(only []string) map[string]bool {
	if len(only) == 0 {
		return nil
	}
	m := make(map[string]bool, len(only))
	for _, n := range only {
		m[n] = true
	}
	return m
}

func (c *Collector) needsReboot(ctx context.Context) bool {
	if c.look("apt-get") {
		return c.exists("/var/run/reboot-required")
	}
	return c.dnfNeedsReboot(ctx)
}

// Scrub starts a scrub of one reported pool; zpool returns at once and the scrub runs in the background.
func (c *Collector) Scrub(ctx context.Context, req *agentv1.ZfsScrub, emit func(*agentv1.Event) error) {
	res := &agentv1.FleetRunResult{RunId: req.GetRunId()}
	defer func() { _ = emit(&agentv1.Event{Payload: &agentv1.Event_FleetRunResult{FleetRunResult: res}}) }()
	pool := req.GetPool()
	c.mu.Lock()
	_, known := c.pools[pool]
	c.mu.Unlock()
	if !poolName.MatchString(pool) || !known {
		res.Error = fmt.Sprintf("no pool named %q on this machine", clip(pool))
		return
	}
	ctx, cancel := context.WithTimeout(ctx, scrubTimeout)
	defer cancel()
	if _, err := c.run(ctx, nil, "zpool", "scrub", pool); err != nil {
		res.Error = clip(commandError("zpool scrub", err).Error())
		return
	}
	res.Ok = true
}

// chunker batches output into FleetRunOutput events, flushing on size or after chunkEvery.
type chunker struct {
	runID string
	emit  func(*agentv1.Event) error
	mu    sync.Mutex
	buf   []byte
	done  chan struct{}
	wg    sync.WaitGroup
}

func newChunker(runID string, emit func(*agentv1.Event) error) *chunker {
	c := &chunker{runID: runID, emit: emit, done: make(chan struct{})}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		t := time.NewTicker(chunkEvery)
		defer t.Stop()
		for {
			select {
			case <-c.done:
				return
			case <-t.C:
				c.flush()
			}
		}
	}()
	return c
}

func (c *chunker) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf = append(c.buf, p...)
	full := len(c.buf) >= chunkBytes
	c.mu.Unlock()
	if full {
		c.flush()
	}
	return len(p), nil
}

func (c *chunker) flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.buf) > 0 {
		n := min(len(c.buf), chunkBytes)
		data := append([]byte(nil), c.buf[:n]...)
		c.buf = c.buf[n:]
		_ = c.emit(&agentv1.Event{Payload: &agentv1.Event_FleetRunOutput{FleetRunOutput: &agentv1.FleetRunOutput{RunId: c.runID, Data: data}}})
	}
}

func (c *chunker) Close() {
	close(c.done)
	c.wg.Wait()
	c.flush()
}
