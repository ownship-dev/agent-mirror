package executors

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// A ready template is a guest booted once with the engine and build tools installed, then
// sealed and turned into a template, so a deploy only clones it.
type readyTemplate struct {
	Vmid string `json:"vmid"`
	Kind string `json:"kind"` // "lxc" | "vm"
	// The VM image's sha256, or the LXC vztmpl volid, it was built from.
	Source  string    `json:"source"`
	BuiltAt time.Time `json:"builtAt"`
}

// readyMaxAge is when a ready template is rebuilt in the background, for current packages.
const readyMaxAge = 30 * 24 * time.Hour

// readyBuildTimeout bounds one build: a boot plus an engine install over a slow line.
var readyBuildTimeout = 30 * time.Minute

// readyKey names a VM image id or an LXC vztmpl volid, and the engine inside.
func readyKey(kind GuestKind, of string, eng EngineKind) string {
	return kindWord(kind) + ":" + of + ":" + normalizeKind(eng).String()
}

func kindWord(k GuestKind) string {
	if k == GuestVM {
		return "vm"
	}
	return "lxc"
}

// readyKeyParts splits a readyKey; ok is false for anything this agent did not write.
func readyKeyParts(key string) (kind GuestKind, of string, eng EngineKind, ok bool) {
	// A volid holds a colon ("local:vztmpl/x"), so the engine is after the last one.
	i := strings.LastIndex(key, ":")
	first := strings.Index(key, ":")
	v, known := agentv1.ContainerEngine_value[key[i+1:]]
	if !known || i <= first {
		return 0, "", 0, false
	}
	return asideKind(retiredGuest{Kind: key[:first]}), key[first+1 : i], EngineKind(v), true
}

// readyToolsScript installs everything a deploy would otherwise install, in one package run.
func readyToolsScript(eng EngineKind, vm bool) string {
	apt, rpm := "curl git ca-certificates openssh-client", "curl git ca-certificates openssh-clients"
	if vm {
		apt, rpm = apt+" qemu-guest-agent", rpm+" qemu-guest-agent"
	}
	engine := `curl -fsSL https://get.docker.com | sh
(systemctl enable docker 2>/dev/null || true)`
	if normalizeKind(eng) == KindPodman {
		apt, rpm = apt+" podman fuse-overlayfs", rpm+" podman fuse-overlayfs"
		engine = `(systemctl enable podman.socket podman-restart.service 2>/dev/null || true)`
	}
	return `set -e
` + guestPathPrefix + `
export LC_ALL=C LANG=C DEBIAN_FRONTEND=noninteractive
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -y -q && apt-get install -y -q ` + apt + `
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y ` + rpm + `
elif command -v yum >/dev/null 2>&1; then
  yum install -y ` + rpm + `
else
  echo "no known package manager (apt-get/dnf/yum)" >&2; exit 1
fi
` + engine + `
curl -fsSL https://nixpacks.com/install.sh | bash
command -v nixpacks >/dev/null
` + nixpacksBasePull(eng)
}

// nixpacksBasePull pulls the base image the installed nixpacks builds FROM, read from the plan it
// writes for a throwaway app, so a clone's first build skips the largest download. Best effort.
func nixpacksBasePull(eng EngineKind) string {
	bin := "docker"
	if normalizeKind(eng) == KindPodman {
		bin = "podman"
	}
	return `d=$(mktemp -d)
echo '{"name":"warm","version":"0.0.0"}' > "$d/package.json"
if nixpacks build "$d" --out "$d" >/dev/null 2>&1; then
  img=$(sed -n 's/^FROM \([^ ]*\).*/\1/p' "$d/.nixpacks/Dockerfile" | head -n 1)
  [ -n "$img" ] && (` + bin + ` pull -q "$img" >/dev/null 2>&1 || true)
fi
rm -rf "$d"`
}

// readySealScript strips what must differ per clone. A VM's host keys come back through
// cloud-init; an LXC has no cloud-init, so it keeps the keys pct create made.
func readySealScript(vm bool) string {
	keys := ""
	if vm {
		keys = "rm -f /etc/ssh/ssh_host_*\n"
	}
	return `export LC_ALL=C LANG=C
(apt-get clean 2>/dev/null || dnf clean all 2>/dev/null || true)
(command -v cloud-init >/dev/null 2>&1 && cloud-init clean --logs) || true
` + keys + `rm -f /var/lib/dbus/machine-id
truncate -s 0 /etc/machine-id
rm -rf /tmp/* /var/tmp/* /root/.bash_history
sync`
}

// linkedCloneOK is true for storage types where Proxmox makes linked clones of a template.
func linkedCloneOK(ctx context.Context, storage string) bool {
	out, err := storageConfig(ctx, storage)
	if err != nil {
		return false
	}
	var cfg struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(out, &cfg) != nil {
		return false
	}
	switch cfg.Type {
	case "lvmthin", "zfspool", "rbd":
		return true
	}
	return false
}

// readyFor returns a ready template's vmid when it was built from source and is still a
// template in Proxmox.
func (o *ProxmoxLXC) readyFor(ctx context.Context, key string, kind GuestKind, source string) (string, bool) {
	if o.vms == nil {
		return "", false
	}
	r, ok := o.vms.ready(key)
	if !ok || r.Source != source {
		return "", false
	}
	all, err := clusterGuests(ctx)
	if err != nil {
		return "", false
	}
	g, ok := all[r.Vmid]
	if !ok || !g.is(kind) || !g.Base || g.Tagged {
		return "", false
	}
	return r.Vmid, true
}

// buildReadyInBackground starts one build per key; a second request while it runs is dropped.
func (o *ProxmoxLXC) buildReadyInBackground(key string, build func(ctx context.Context, logLine LogFunc) error) {
	release, ok := o.readyLocks.tryLock(key)
	if !ok {
		return
	}
	go func() {
		defer release()
		ctx, cancel := context.WithTimeout(context.Background(), readyBuildTimeout)
		defer cancel()
		_ = build(ctx, func(agentv1.LogStream, string) {})
	}()
}

// recordReady stores a new ready template and retires the one it replaces. A template that
// linked clones still use can't be destroyed yet; the sweep retries it.
func (o *ProxmoxLXC) recordReady(ctx context.Context, key string, r readyTemplate, destroy func(ctx context.Context, vmid string) error) error {
	old, hadOld := o.vms.ready(key)
	if err := o.vms.setReady(key, r); err != nil {
		return err
	}
	if hadOld && old.Vmid != r.Vmid {
		o.retireReady(ctx, old, destroy)
	}
	return nil
}

func (o *ProxmoxLXC) retireReady(ctx context.Context, r readyTemplate, destroy func(ctx context.Context, vmid string) error) {
	if err := destroy(ctx, r.Vmid); err != nil {
		_ = o.vms.addStale(retiredGuest{Vmid: r.Vmid, Kind: r.Kind})
	}
}

// dropReadyFor retires every ready template of a VM image id or vztmpl volid.
func (o *ProxmoxLXC) dropReadyFor(ctx context.Context, kind GuestKind, of string) {
	prefix := kindWord(kind) + ":" + of + ":"
	for key, r := range o.vms.readies() {
		if strings.HasPrefix(key, prefix) {
			_ = o.vms.removeReady(key)
			o.retireReady(ctx, r, o.readyDestroyer(kind))
		}
	}
}

func (o *ProxmoxLXC) readyDestroyer(kind GuestKind) func(ctx context.Context, vmid string) error {
	if kind == GuestVM {
		return o.destroyReadyVM
	}
	return o.destroyReadyLXC
}

// sweepReady removes retired templates no clone uses any more, and rebuilds ready templates
// that are old or whose image file changed.
func (o *ProxmoxLXC) sweepReady(ctx context.Context) {
	o.warmReadyLXC(ctx)
	if o.vms == nil || (len(o.vms.readies()) == 0 && len(o.vms.stale()) == 0) {
		return
	}
	for _, s := range o.vms.stale() {
		if err := o.readyDestroyer(asideKind(s))(ctx, s.Vmid); err == nil {
			_ = o.vms.removeStale(s.Vmid)
		}
	}
	images, _ := o.allVMImages(ctx)
	for key, r := range o.vms.readies() {
		kind, of, eng, ok := readyKeyParts(key)
		if !ok {
			continue
		}
		switch kind {
		case GuestVM:
			img, ok := usableImage(images, of)
			// An expired catalogue copy keeps its template; the next deploy fetches it again.
			if !ok || (img.Info.GetSha256() == r.Source && time.Since(r.BuiltAt) < readyMaxAge) {
				continue
			}
			o.buildReadyInBackground(key, func(ctx context.Context, logLine LogFunc) error {
				_, err := o.buildReadyVM(ctx, img, eng, logLine)
				return err
			})
		case GuestLXC:
			if time.Since(r.BuiltAt) < readyMaxAge {
				continue
			}
			volid := of
			o.buildReadyInBackground(key, func(ctx context.Context, logLine LogFunc) error {
				_, err := o.buildReadyLXC(ctx, volid, eng, logLine)
				return err
			})
		}
	}
}

func usableImage(images []vmImageFile, id string) (vmImageFile, bool) {
	for _, img := range images {
		if img.Info.GetUsable() && img.Info.GetId() == id {
			return img, true
		}
	}
	return vmImageFile{}, false
}

// PrepareReadyVM builds the Docker ready template for a freshly downloaded image, so the
// first deploy only clones.
func (o *ProxmoxLXC) PrepareReadyVM(ctx context.Context, id string, logLine LogFunc) error {
	images, _ := o.allVMImages(ctx)
	for _, img := range images {
		if img.Info.GetId() != id {
			continue
		}
		if !img.Info.GetUsable() {
			return fmt.Errorf("VM image %s is not usable: %s", id, img.Info.GetReason())
		}
		if reason := o.vmHostBlockedReason(ctx); reason != "" {
			return fmt.Errorf("%s", reason)
		}
		key := readyKey(GuestVM, id, KindDocker)
		if _, ok := o.readyFor(ctx, key, GuestVM, img.Info.GetSha256()); ok {
			return nil
		}
		release := o.readyLocks.lock(key)
		defer release()
		if _, ok := o.readyFor(ctx, key, GuestVM, img.Info.GetSha256()); ok {
			return nil
		}
		_, err := o.buildReadyVM(ctx, img, KindDocker, logLine)
		return err
	}
	return fmt.Errorf("VM image %s is not on this machine", id)
}

// phaseTimer collects how long each deploy step took, for one summary line in the log.
type phaseTimer struct {
	start time.Time
	last  time.Time
	parts []string
}

func newPhaseTimer() *phaseTimer {
	now := time.Now()
	return &phaseTimer{start: now, last: now}
}

func (p *phaseTimer) mark(name string) {
	now := time.Now()
	p.parts = append(p.parts, fmt.Sprintf("%s %s", name, roundDur(now.Sub(p.last))))
	p.last = now
}

func (p *phaseTimer) line() string {
	return "timings: " + strings.Join(p.parts, ", ") + fmt.Sprintf(" (total %s)", roundDur(time.Since(p.start)))
}

func roundDur(d time.Duration) time.Duration {
	if d < 10*time.Second {
		return d.Round(100 * time.Millisecond)
	}
	return d.Round(time.Second)
}

// warmReadyLXC builds the Docker ready template for the template a deploy would auto-pick, so a
// machine's first deploy clones it instead of installing the engine and Nixpacks itself.
func (o *ProxmoxLXC) warmReadyLXC(ctx context.Context) {
	if o.vms == nil {
		return
	}
	for key := range o.vms.readies() {
		if kind, _, eng, ok := readyKeyParts(key); ok && kind == GuestLXC && normalizeKind(eng) == KindDocker {
			return
		}
	}
	volids, _ := o.templatesOn(ctx, o.localNodeName(ctx))
	volid, err := rankFallback(forArch(volids, vmHostArch))
	if err != nil {
		return
	}
	o.buildReadyInBackground(readyKey(GuestLXC, volid, KindDocker), func(ctx context.Context, logLine LogFunc) error {
		_, err := o.buildReadyLXC(ctx, volid, KindDocker, logLine)
		return err
	})
}
