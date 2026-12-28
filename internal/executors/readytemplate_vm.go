package executors

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// vmExecPoll is how often a long guest exec is polled; tests shorten it.
var vmExecPoll = 2 * time.Second

// vmGuestExecLong runs argv through the guest agent without qm's 60s cap, polling its status.
func vmGuestExecLong(ctx context.Context, vmid string, argv ...string) (string, error) {
	out, err := qmOutput(ctx, append([]string{"guest", "exec", vmid, "--timeout", "0", "--"}, argv...)...)
	if err != nil {
		return "", qmErr("guest exec", out, err)
	}
	var started struct {
		Pid int `json:"pid"`
	}
	if err := json.Unmarshal(out, &started); err != nil || started.Pid <= 0 {
		return "", fmt.Errorf("guest exec: no pid in the reply")
	}
	pid := strconv.Itoa(started.Pid)
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(vmExecPoll):
		}
		out, err := qmOutput(ctx, "guest", "exec-status", vmid, pid)
		if err != nil {
			return "", qmErr("guest exec-status", out, err)
		}
		var st struct {
			Exited   int    `json:"exited"`
			ExitCode int    `json:"exitcode"`
			OutData  string `json:"out-data"`
			ErrData  string `json:"err-data"`
		}
		if err := json.Unmarshal(out, &st); err != nil {
			return "", fmt.Errorf("guest exec-status: unparseable reply")
		}
		if st.Exited != 1 {
			continue
		}
		if st.ExitCode != 0 {
			return st.OutData, fmt.Errorf("%s exited %d: %s", argv[0], st.ExitCode, tailText(st.ErrData+st.OutData, 600))
		}
		return st.OutData, nil
	}
}

func tailText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

// buildReadyVM clones the image's template, boots it once to install the engine and build
// tools, seals it and turns it into a template. The caller holds the key's ready lock.
func (o *ProxmoxLXC) buildReadyVM(ctx context.Context, img vmImageFile, eng EngineKind, logLine LogFunc) (string, error) {
	if o.vm == nil {
		o.vm = newVMGuest(o)
	}
	id := img.Info.GetId()
	base, err := o.ensureVMBase(ctx, img, logLine)
	if err != nil {
		return "", err
	}
	if !validPctArg(o.cfg.Storage, reNode) || o.cfg.Storage == "" {
		return "", fmt.Errorf("invalid Proxmox storage in the agent config")
	}
	o.vmidMu.Lock()
	vmid, err := nextVmid(ctx)
	if err != nil {
		o.vmidMu.Unlock()
		return "", err
	}
	name := "ownship-ready-" + strings.ReplaceAll(id, "_", "-")
	out, err := qmOutput(ctx, "clone", base, vmid, "--name", name, "--full", "1", "--storage", o.cfg.Storage)
	o.vmidMu.Unlock()
	if err != nil {
		return "", qmErr("clone VM template", out, err)
	}
	fail := func(e error) (string, error) {
		bg := context.Background()
		_, _ = qmOutput(bg, "stop", vmid)
		_, _ = qmOutput(bg, "destroy", vmid, "--purge", "--destroy-unreferenced-disks", "1")
		return "", fmt.Errorf("ready template for %s: %w", id, e)
	}
	logLine(agentv1.LogStream_LOG_STREAM_SYSTEM, "building the ready template for "+id+" as VM "+vmid+" (engine, git, Nixpacks)")
	args := []string{"set", vmid, "--tags", ownshipBaseTag, "--cores", "2", "--memory", "2048",
		"--ipconfig0", "ip=dhcp", "--ciuser", vmUser}
	if ref, err := o.ensureVendorSnippet(ctx); err == nil {
		args = append(args, "--cicustom", "vendor="+ref)
	}
	if out, err := qmOutput(ctx, args...); err != nil {
		return fail(qmErr("configure", out, err))
	}
	if cfg, err := o.vm.Config(ctx, vmid); err == nil {
		if err := o.vm.growDisk(ctx, vmid, parseQMConfig(cfg)["scsi0"], o.cfg.RootfsGB); err != nil {
			return fail(err)
		}
	}
	if out, err := qmOutput(ctx, "start", vmid); err != nil {
		return fail(qmErr("start", out, err))
	}
	if err := waitVMAgent(ctx, vmid, vmFirstBootTimeout); err != nil {
		return fail(err)
	}
	// cloud-init may still be installing; package managers would fight over the lock.
	_, _ = vmGuestExecLong(ctx, vmid, "sh", "-c", "cloud-init status --wait >/dev/null 2>&1; true")
	if _, err := vmGuestExecLong(ctx, vmid, "sh", "-c", readyToolsScript(eng, true)); err != nil {
		return fail(err)
	}
	if _, err := vmGuestExecLong(ctx, vmid, "sh", "-c", readySealScript(true)); err != nil {
		return fail(err)
	}
	if out, err := qmOutput(ctx, "shutdown", vmid, "--timeout", "120", "--forceStop", "1"); err != nil {
		return fail(qmErr("shut down", out, err))
	}
	// The guest agent is installed now, so clones boot without the vendor snippet's apt run.
	if out, err := qmOutput(ctx, "set", vmid, "--delete", "cicustom"); err != nil {
		return fail(qmErr("drop the vendor snippet", out, err))
	}
	if out, err := qmOutput(ctx, "template", vmid); err != nil {
		return fail(qmErr("convert to template", out, err))
	}
	r := readyTemplate{Vmid: vmid, Kind: "vm", Source: img.Info.GetSha256(), BuiltAt: time.Now()}
	if err := o.recordReady(ctx, readyKey(GuestVM, id, eng), r, o.destroyReadyVM); err != nil {
		return fail(err)
	}
	logLine(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, "ready template for "+id+" is VM "+vmid)
	return vmid, nil
}

func waitVMAgent(ctx context.Context, vmid string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	backoff := 500 * time.Millisecond
	for {
		if vmAgentPing(ctx, vmid) == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return errNoGuestAgent(vmid)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = growBackoff(backoff, vmPollMaxBackoff)
	}
}

// destroyReadyVM removes a ready template this agent built, and nothing else. Proxmox refuses
// while a linked clone still uses it, which keeps it on the stale list.
func (o *ProxmoxLXC) destroyReadyVM(ctx context.Context, vmid string) error {
	all, err := clusterGuests(ctx)
	if err != nil {
		return err
	}
	g, ok := all[vmid]
	if !ok || !g.is(GuestVM) || !g.Base || g.Tagged {
		return nil
	}
	if out, err := qmOutput(ctx, "destroy", vmid, "--purge"); err != nil {
		return qmErr("remove ready template", out, err)
	}
	return nil
}
