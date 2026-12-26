// Package fleet reports the host's inventory, pending package updates and ZFS pools, and applies
// updates or scrubs a pool when the control plane asks. Every command runs in argv form.
package fleet

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// Capability matches 'fleet_v1' in @ownship/core: this agent reports Fleet facts and takes Fleet commands.
const Capability = "fleet_v1"

// PackagesCapability matches 'fleet_packages': FleetApplyUpdates.packages limits a run to those packages.
const PackagesCapability = "fleet_packages"

const (
	InventoryInterval = 6 * time.Hour
	UpdatesInterval   = 6 * time.Hour
	ZfsInterval       = time.Hour
	// The first package check waits out the agent's start, when deploys and adoption run.
	firstUpdatesDelay = 2 * time.Minute
	// A check skipped for a deploy is retried soon after, not at the next interval.
	busyRetry    = 10 * time.Minute
	probeTimeout = 2 * time.Minute
	// apt-get update on a slow mirror can take a while; a scan still ends.
	updatesTimeout = 10 * time.Minute
)

// runFunc runs a command and returns its stdout; tests replace it.
type runFunc func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)

type Collector struct {
	run      runFunc
	stream   streamFunc
	readFile func(string) ([]byte, error)
	exists   func(string) bool
	look     func(string) bool
	now      func() time.Time
	// Reports whether a deploy is running, so the update check doesn't compete with it.
	Busy func() bool
	// GPUs come from the executor, which already detects them.
	GPUs func(context.Context) []*agentv1.Gpu
	// The agent's version, reported with the inventory.
	Version string
	// The host's node name, as the other reports carry it.
	Node string

	mu      sync.Mutex
	running bool
	lastPkg *agentv1.FleetUpdates
	pools   map[string]struct{}
}

func New() *Collector {
	return &Collector{
		run:      runCommand,
		stream:   streamCommand,
		readFile: os.ReadFile,
		exists:   func(p string) bool { _, err := os.Stat(p); return err == nil },
		look:     func(n string) bool { _, err := exec.LookPath(n); return err == nil },
		now:      time.Now,
		pools:    map[string]struct{}{},
	}
}

func runCommand(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), append([]string{"LANG=C", "LC_ALL=C"}, env...)...)
	return cmd.Output()
}

func (c *Collector) out(ctx context.Context, name string, args ...string) []byte {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	b, _ := c.run(ctx, nil, name, args...)
	return b
}

// Inventory is read-only and cheap: files under /proc and a few one-shot commands.
func (c *Collector) Inventory(ctx context.Context, node string) *agentv1.FleetInventory {
	inv := &agentv1.FleetInventory{Node: clip(node), Arch: runtime.GOARCH, AgentVersion: clip(c.Version), Ts: c.now().Unix()}
	if b, err := c.readFile("/etc/os-release"); err == nil {
		r := parseOSRelease(b)
		inv.OsId, inv.OsName, inv.OsVersion = r.id, r.name, r.version
	}
	inv.Kernel = clip(string(c.out(ctx, "uname", "-r")))
	if c.look("pveversion") {
		// "pve-manager/8.2.4/faa83925c9641325 (running kernel: 6.8.12-1-pve)"
		if _, rest, ok := strings.Cut(string(c.out(ctx, "pveversion")), "pve-manager/"); ok {
			inv.ProxmoxVersion = clip(strings.SplitN(rest, "/", 2)[0])
		}
	}
	if b, err := c.readFile("/proc/cpuinfo"); err == nil {
		cpu := parseCPUInfo(b)
		inv.CpuModel, inv.CpuCores, inv.CpuThreads = cpu.model, cpu.cores, cpu.threads
	}
	if b, err := c.readFile("/proc/meminfo"); err == nil {
		inv.MemTotalBytes = parseMemTotal(b)
	}
	if b, err := c.readFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			secs, _ := strconv.ParseFloat(f[0], 64)
			inv.UptimeSeconds = uint64(secs)
		}
	}
	inv.Disks = parseLsblk(c.out(ctx, "lsblk", "-J", "-b", "-d", "-o", "NAME,MODEL,SERIAL,SIZE,ROTA,TRAN,TYPE"))
	inv.Interfaces = parseIPAddr(c.out(ctx, "ip", "-j", "-d", "addr"))
	for _, n := range inv.Interfaces {
		if b, err := c.readFile(filepath.Join("/sys/class/net", n.Name, "speed")); err == nil {
			// Virtual and down links read -1 or fail.
			if s, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && s > 0 {
				n.SpeedMbps = uint32(s)
			}
		}
	}
	if c.GPUs != nil {
		inv.Gpus = c.GPUs(ctx)
	}
	return inv
}

// Updates lists pending packages; nil means the check was skipped because a deploy is running.
func (c *Collector) Updates(ctx context.Context, node string) *agentv1.FleetUpdates {
	if c.Busy != nil && c.Busy() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, updatesTimeout)
	defer cancel()
	u := &agentv1.FleetUpdates{Node: clip(node), Ts: c.now().Unix()}
	var err error
	switch {
	case c.look("apt-get"):
		u.Manager, u.Supported = "apt", true
		u.Packages, err = c.aptPending(ctx, true)
		u.RebootRequired = c.exists("/var/run/reboot-required")
	case c.look("dnf"):
		u.Manager, u.Supported = "dnf", true
		u.Packages, err = c.dnfPending(ctx)
		u.RebootRequired = c.dnfNeedsReboot(ctx)
	default:
		return u
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		u.Error = clip(err.Error())
		if c.lastPkg != nil {
			u.Packages = c.lastPkg.Packages
		}
		return u
	}
	c.lastPkg = u
	return u
}

func (c *Collector) aptPending(ctx context.Context, refresh bool) ([]*agentv1.PackageUpdate, error) {
	if refresh {
		if _, err := c.run(ctx, aptEnv, "apt-get", "update", "-qq"); err != nil {
			return nil, commandError("apt-get update", err)
		}
	}
	b, err := c.run(ctx, aptEnv, "apt", "list", "--upgradable")
	if err != nil {
		return nil, commandError("apt list", err)
	}
	return parseAptUpgradable(b), nil
}

func (c *Collector) dnfPending(ctx context.Context) ([]*agentv1.PackageUpdate, error) {
	b, err := c.run(ctx, nil, "dnf", "-q", "check-update")
	// check-update exits 100 when updates are available.
	var ee *exec.ExitError
	if err != nil && !(errors.As(err, &ee) && ee.ExitCode() == 100) {
		return nil, commandError("dnf check-update", err)
	}
	pkgs := parseDnfCheckUpdate(b)
	if sec, err := c.run(ctx, nil, "dnf", "-q", "updateinfo", "list", "--security"); err == nil {
		markDnfSecurity(pkgs, sec)
	}
	return pkgs, nil
}

func (c *Collector) dnfNeedsReboot(ctx context.Context) bool {
	if !c.look("needs-restarting") {
		return false
	}
	_, err := c.run(ctx, nil, "needs-restarting", "-r")
	var ee *exec.ExitError
	return errors.As(err, &ee) && ee.ExitCode() == 1
}

// Zfs reports the host's pools; ok is false when the host has no zpool.
func (c *Collector) Zfs(ctx context.Context, node string) (*agentv1.ZfsReport, bool) {
	if !c.look("zpool") {
		return nil, false
	}
	pools := parseZpoolList(c.out(ctx, "zpool", "list", "-H", "-p", "-o", "name,health,size,alloc,free,frag"))
	applyZpoolStatus(pools, c.out(ctx, "zpool", "status", "-p"), time.Local)
	c.mu.Lock()
	c.pools = map[string]struct{}{}
	for _, p := range pools {
		c.pools[p.Name] = struct{}{}
	}
	c.mu.Unlock()
	return &agentv1.ZfsReport{Node: clip(node), Pools: pools, Ts: c.now().Unix()}, true
}

func commandError(what string, err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return errors.New(what + ": " + lastLine(string(ee.Stderr)))
	}
	return errors.New(what + ": " + err.Error())
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// Report runs one scan and emits whatever it found.
func (c *Collector) Report(ctx context.Context, node string, emit func(*agentv1.Event) error, inventory, updates, zfs bool) error {
	if inventory {
		if err := emit(&agentv1.Event{Payload: &agentv1.Event_FleetInventory{FleetInventory: c.Inventory(ctx, node)}}); err != nil {
			return err
		}
	}
	if updates {
		if u := c.Updates(ctx, node); u != nil {
			if err := emit(&agentv1.Event{Payload: &agentv1.Event_FleetUpdates{FleetUpdates: u}}); err != nil {
				return err
			}
		}
	}
	if zfs {
		if z, ok := c.Zfs(ctx, node); ok {
			if err := emit(&agentv1.Event{Payload: &agentv1.Event_ZfsReport{ZfsReport: z}}); err != nil {
				return err
			}
		}
	}
	return nil
}

// Scan reports everything now, for a FleetScan.
func (c *Collector) Scan(ctx context.Context, emit func(*agentv1.Event) error) error {
	return c.Report(ctx, c.Node, emit, true, true, true)
}

// Loop reports at start and then on each interval until ctx ends or emitting fails. A reconnect
// resends a recent package list rather than running apt-get update again.
func (c *Collector) Loop(ctx context.Context, emit func(*agentv1.Event) error) {
	node := c.Node
	if err := c.Report(ctx, node, emit, true, false, true); err != nil {
		return
	}
	updWait := firstUpdatesDelay
	if u := c.recentUpdates(); u != nil {
		if err := emit(&agentv1.Event{Payload: &agentv1.Event_FleetUpdates{FleetUpdates: u}}); err != nil {
			return
		}
		updWait = UpdatesInterval - c.now().Sub(time.Unix(u.GetTs(), 0))
	}
	upd := time.NewTimer(updWait)
	inv := time.NewTicker(InventoryInterval)
	zfs := time.NewTicker(ZfsInterval)
	defer upd.Stop()
	defer inv.Stop()
	defer zfs.Stop()
	for {
		var err error
		select {
		case <-ctx.Done():
			return
		case <-inv.C:
			err = c.Report(ctx, node, emit, true, false, false)
		case <-upd.C:
			u := c.Updates(ctx, node)
			if u == nil {
				upd.Reset(busyRetry)
				continue
			}
			err = emit(&agentv1.Event{Payload: &agentv1.Event_FleetUpdates{FleetUpdates: u}})
			upd.Reset(UpdatesInterval)
		case <-zfs.C:
			err = c.Report(ctx, node, emit, false, false, true)
		}
		if err != nil {
			return
		}
	}
}

// recentUpdates is the last good package list, if it is younger than UpdatesInterval.
func (c *Collector) recentUpdates() *agentv1.FleetUpdates {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastPkg == nil || c.now().Sub(time.Unix(c.lastPkg.GetTs(), 0)) >= UpdatesInterval {
		return nil
	}
	return c.lastPkg
}
