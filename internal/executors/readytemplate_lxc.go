package executors

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// buildReadyLXC creates an LXC from the vztmpl, installs the engine and build tools, seals it
// and turns it into a template. The caller holds the key's ready lock.
func (o *ProxmoxLXC) buildReadyLXC(ctx context.Context, volid string, eng EngineKind, logLine LogFunc) (string, error) {
	if !validPctArg(volid, reVolid) || volid == "" {
		return "", fmt.Errorf("invalid base template %q", volid)
	}
	if !validPctArg(o.cfg.Storage, reNode) || o.cfg.Storage == "" {
		return "", fmt.Errorf("invalid Proxmox storage in the agent config")
	}
	net0, _, err := net0Arg(o.cfg.Bridge, nil)
	if err != nil {
		return "", err
	}
	o.vmidMu.Lock()
	vmid, err := nextVmid(ctx)
	if err != nil {
		o.vmidMu.Unlock()
		return "", err
	}
	out, err := pct(ctx, "create", vmid, volid,
		"--hostname", "ownship-ready",
		"--cores", "2",
		"--memory", "2048",
		"--rootfs", fmt.Sprintf("%s:%d", o.cfg.Storage, o.cfg.RootfsGB),
		"--net0", net0,
		"--features", "nesting=1,keyctl=1",
		"--unprivileged", "1",
		"--tags", ownshipBaseTag,
	).CombinedOutput()
	o.vmidMu.Unlock()
	if err != nil {
		return "", fmt.Errorf("ready template from %s: create lxc: %s", volid, strings.TrimSpace(string(out)))
	}
	fail := func(e error) (string, error) {
		bg := context.Background()
		_ = pct(bg, "stop", vmid).Run()
		_ = pct(bg, "destroy", vmid, "--purge").Run()
		return "", fmt.Errorf("ready template from %s: %w", volid, e)
	}
	logLine(agentv1.LogStream_LOG_STREAM_SYSTEM, "building the ready template for "+volid+" as LXC "+vmid+" (engine, git, Nixpacks)")
	if out, err := pct(ctx, "start", vmid).CombinedOutput(); err != nil {
		return fail(fmt.Errorf("start: %s", strings.TrimSpace(string(out))))
	}
	ref := guestRef{lxcGuest{}, vmid}
	if _, err := o.waitForIP(ctx, ref); err != nil {
		return fail(err)
	}
	quiet := func(agentv1.LogStream, string) {}
	if err := runStreamingCmd(pct(ctx, "exec", vmid, "--", "sh", "-c", readyToolsScript(eng, false)), quiet); err != nil {
		return fail(fmt.Errorf("install tools: %w", err))
	}
	if err := runStreamingCmd(pct(ctx, "exec", vmid, "--", "sh", "-c", readySealScript(false)), quiet); err != nil {
		return fail(fmt.Errorf("seal: %w", err))
	}
	if out, err := pct(ctx, "shutdown", vmid, "--timeout", "60", "--forceStop", "1").CombinedOutput(); err != nil {
		return fail(fmt.Errorf("shut down: %s", strings.TrimSpace(string(out))))
	}
	if out, err := pct(ctx, "template", vmid).CombinedOutput(); err != nil {
		return fail(fmt.Errorf("convert to template: %s", strings.TrimSpace(string(out))))
	}
	r := readyTemplate{Vmid: vmid, Kind: "lxc", Source: volid, BuiltAt: time.Now()}
	if err := o.recordReady(ctx, readyKey(GuestLXC, volid, eng), r, o.destroyReadyLXC); err != nil {
		return fail(err)
	}
	logLine(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, "ready template for "+volid+" is LXC "+vmid)
	return vmid, nil
}

// destroyReadyLXC removes a ready template this agent built, and nothing else. Proxmox refuses
// while a linked clone still uses it, which keeps it on the stale list.
func (o *ProxmoxLXC) destroyReadyLXC(ctx context.Context, vmid string) error {
	all, err := clusterGuests(ctx)
	if err != nil {
		return err
	}
	g, ok := all[vmid]
	if !ok || !g.is(GuestLXC) || !g.Base || g.Tagged {
		return nil
	}
	if out, err := pct(ctx, "destroy", vmid, "--purge").CombinedOutput(); err != nil {
		return fmt.Errorf("remove ready template: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// cloneReadyLXC clones a ready template (linked where the storage allows) and applies what a
// pct create would have set. The caller holds vmidMu, so a cleanup can't hit a reused vmid.
func cloneReadyLXC(ctx context.Context, req createReq, readyVmid string, linked bool) error {
	net0, nameservers, err := net0Arg(req.Net.Bridge, req.Net.Network)
	if err != nil {
		return err
	}
	args := []string{"clone", readyVmid, req.Vmid, "--hostname", req.Hostname}
	how := "linked clone"
	if !linked {
		args = append(args, "--full", "1", "--storage", req.Storage)
		how = "full clone"
	}
	req.LogLine(agentv1.LogStream_LOG_STREAM_SYSTEM, "creating LXC "+req.Vmid+" as a "+how+" of the ready template "+readyVmid)
	if out, err := pct(ctx, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("clone ready template: %s", strings.TrimSpace(string(out)))
	}
	// A half-made clone still carries the template's tag; never leave it behind.
	fail := func(e error) error {
		_ = pct(context.Background(), "destroy", req.Vmid, "--purge").Run()
		return e
	}
	set := []string{"set", req.Vmid, "--cores", req.Cores, "--memory", req.MemoryMB, "--net0", net0,
		"--onboot", "1", "--tags", ownshipTag}
	if len(nameservers) > 0 {
		set = append(set, "--nameserver", strings.Join(nameservers, " "))
	}
	if out, err := pct(ctx, set...).CombinedOutput(); err != nil {
		return fail(fmt.Errorf("configure lxc: %s", strings.TrimSpace(string(out))))
	}
	if cfg, err := pct(ctx, "config", req.Vmid).Output(); err == nil {
		if have, ok := diskSizeGB(parseQMConfig(string(cfg))["rootfs"]); ok && have < req.RootfsGB {
			if out, err := pct(ctx, "resize", req.Vmid, "rootfs", strconv.Itoa(req.RootfsGB)+"G").CombinedOutput(); err != nil {
				return fail(fmt.Errorf("grow lxc disk: %s", strings.TrimSpace(string(out))))
			}
		}
	}
	return nil
}
