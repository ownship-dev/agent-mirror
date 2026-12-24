package backup

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// CapabilityPBS is announced only where PBS jobs can run.
const CapabilityPBS = "backup_pbs"

// ErrPBSUnavailable is the refusal for a machine that can't reach a Proxmox Backup Server.
const ErrPBSUnavailable = "PBS needs a Proxmox host with proxmox-backup-client"

// PBS holds whole guests (through a pvesm storage) and host paths (as .pxar archives).
type PBS struct {
	// StorageDir is /etc/pve/priv/storage, where pvesm keeps a storage's secrets.
	StorageDir string
	WorkDir    string
	Command    func(ctx context.Context, name string, args ...string) *exec.Cmd
	Available  func() bool
}

func NewPBS(workDir string) *PBS {
	return &PBS{
		StorageDir: "/etc/pve/priv/storage",
		WorkDir:    workDir,
		Command:    exec.CommandContext,
		Available: func() bool {
			_, err := exec.LookPath("proxmox-backup-client")
			_, pve := os.Stat("/etc/pve/local")
			return err == nil && pve == nil
		},
	}
}

var (
	pbsTokenRe = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+$`)
	pbsStoreRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	pbsNsRe    = regexp.MustCompile(`^[A-Za-z0-9/_-]{0,128}$`)
	pbsFpRe    = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$`)
	pbsSnapRe  = regexp.MustCompile(`^(vm|ct|host)/[A-Za-z0-9_.-]{1,64}/[0-9TZ:-]{10,32}$`)
)

func validPBS(t *agentv1.PbsTarget) error {
	if !serverRe.MatchString(t.GetServer()) || !pbsStoreRe.MatchString(t.GetDatastore()) || !pbsTokenRe.MatchString(t.GetTokenId()) ||
		!pbsNsRe.MatchString(t.GetNamespace()) || (t.GetFingerprint() != "" && !pbsFpRe.MatchString(t.GetFingerprint())) {
		return fmt.Errorf("invalid PBS destination")
	}
	return nil
}

func storeID(repoID string) string { return "ownship-pbs-" + repoID }

func (t pbsTarget) repository() string {
	port := t.t.GetPort()
	if port == 0 {
		port = 8007
	}
	return fmt.Sprintf("%s@%s:%d:%s", t.t.GetTokenId(), t.t.GetServer(), port, t.t.GetDatastore())
}

type pbsTarget struct {
	t       *agentv1.PbsTarget
	keyFile string
	env     []string
}

// keyJSON is a PBS key file for a raw 32-byte key, unprotected (kdf none) as pvesm expects.
func keyJSON(key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("a PBS key is 32 bytes")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	return json.Marshal(map[string]any{"kdf": nil, "created": now, "modified": now, "data": base64.StdEncoding.EncodeToString(key)})
}

func (p *PBS) open(repo *agentv1.BackupRepo) (pbsTarget, func(), error) {
	if p == nil || !p.Available() {
		return pbsTarget{}, nil, fmt.Errorf(ErrPBSUnavailable)
	}
	t := repo.GetPbs()
	if err := validPBS(t); err != nil {
		return pbsTarget{}, nil, err
	}
	kj, err := keyJSON(repo.GetPassword())
	if err != nil {
		return pbsTarget{}, nil, err
	}
	o := &Opener{WorkDir: p.WorkDir}
	kf, err := o.secretFile("pbskey", kj)
	if err != nil {
		return pbsTarget{}, nil, err
	}
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PBS_PASSWORD=" + t.GetTokenSecret()}
	if t.GetFingerprint() != "" {
		env = append(env, "PBS_FINGERPRINT="+t.GetFingerprint())
	}
	return pbsTarget{t: t, keyFile: kf, env: env}, func() { _ = os.Remove(kf) }, nil
}

func (p *PBS) client(ctx context.Context, t pbsTarget, args ...string) *exec.Cmd {
	full := append(args, "--repository", t.repository(), "--keyfile", t.keyFile)
	if t.t.GetNamespace() != "" {
		full = append(full, "--ns", t.t.GetNamespace())
	}
	cmd := p.Command(ctx, "proxmox-backup-client", full...)
	cmd.Env = t.env
	return cmd
}

// ensureStorage registers the datastore with pvesm for vzdump; secrets go into pvesm's own files.
func (p *PBS) ensureStorage(ctx context.Context, repoID string, t pbsTarget) (string, error) {
	id := storeID(repoID)
	port := t.t.GetPort()
	if port == 0 {
		port = 8007
	}
	opts := []string{"--server", t.t.GetServer(), "--port", strconv.Itoa(int(port)), "--datastore", t.t.GetDatastore(), "--username", t.t.GetTokenId()}
	if t.t.GetFingerprint() != "" {
		opts = append(opts, "--fingerprint", t.t.GetFingerprint())
	}
	if t.t.GetNamespace() != "" {
		opts = append(opts, "--namespace", t.t.GetNamespace())
	}
	verb := []string{"add", "pbs", id, "--content", "backup"}
	if p.Command(ctx, "pvesm", "status", "--storage", id).Run() == nil {
		verb = []string{"set", id}
	}
	if out, err := p.Command(ctx, "pvesm", append(verb, opts...)...).CombinedOutput(); err != nil {
		return "", fmt.Errorf("pvesm: %s", firstLine(string(out), err))
	}
	key, _ := os.ReadFile(t.keyFile)
	if err := os.MkdirAll(p.StorageDir, 0o700); err != nil {
		return "", err
	}
	for name, data := range map[string][]byte{id + ".pw": []byte(t.t.GetTokenSecret()), id + ".enc": key} {
		if err := os.WriteFile(filepath.Join(p.StorageDir, name), data, 0o600); err != nil {
			return "", err
		}
	}
	return id, nil
}

type pbsSnapshot struct {
	Type string `json:"backup-type"`
	ID   string `json:"backup-id"`
	Time int64  `json:"backup-time"`
	Size uint64 `json:"size"`
}

func (s pbsSnapshot) name() string {
	return fmt.Sprintf("%s/%s/%s", s.Type, s.ID, time.Unix(s.Time, 0).UTC().Format("2006-01-02T15:04:05Z"))
}

// latest is the newest snapshot of a group, read back after a take.
func (p *PBS) latest(ctx context.Context, t pbsTarget, group string) (pbsSnapshot, error) {
	out, err := p.client(ctx, t, "snapshot", "list", group, "--output-format", "json").Output()
	if err != nil {
		return pbsSnapshot{}, fmt.Errorf("list snapshots: %v", err)
	}
	var snaps []pbsSnapshot
	if err := json.Unmarshal(out, &snaps); err != nil || len(snaps) == 0 {
		return pbsSnapshot{}, fmt.Errorf("the backup left no snapshot")
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Time > snaps[j].Time })
	return snaps[0], nil
}

// Take backs up a guest through vzdump or a host path as a .pxar; volumes and databases go to restic.
func (m *Manager) pbsTake(ctx context.Context, repo *agentv1.BackupRepo, src *agentv1.BackupSource, tag string) (Snapshot, error) {
	t, done, err := m.PBS.open(repo)
	if err != nil {
		return Snapshot{}, err
	}
	defer done()
	switch k := src.GetKind().(type) {
	case *agentv1.BackupSource_Guest:
		if ok, err := m.Guests.exists(k.Guest); err != nil || !ok {
			return Snapshot{}, fmt.Errorf("guest %d is not on this node; vzdump only reaches local guests", k.Guest.GetVmid())
		}
		store, err := m.PBS.ensureStorage(ctx, repo.GetId(), t)
		if err != nil {
			return Snapshot{}, err
		}
		cmd := m.PBS.Command(ctx, "vzdump", strconv.Itoa(int(k.Guest.GetVmid())), "--storage", store, "--mode", "snapshot")
		if out, err := cmd.CombinedOutput(); err != nil {
			return Snapshot{}, fmt.Errorf("vzdump: %s", lastLine(string(out), err))
		}
		group := map[string]string{"lxc": "ct", "vm": "vm"}[k.Guest.GetKind()] + "/" + strconv.Itoa(int(k.Guest.GetVmid()))
		s, err := m.PBS.latest(ctx, t, group)
		if err != nil {
			return Snapshot{}, err
		}
		return Snapshot{ID: s.name(), BytesTotal: s.Size, N: 1}, nil
	case *agentv1.BackupSource_HostPath:
		path, err := m.allowedHostPath(k.HostPath)
		if err != nil {
			return Snapshot{}, err
		}
		if !tagRe.MatchString(tag) {
			return Snapshot{}, fmt.Errorf("invalid tag")
		}
		id := "ownship-" + strings.NewReplacer("=", "-", ":", "-").Replace(tag)
		cmd := m.PBS.client(ctx, t, "backup", "root.pxar:"+path, "--backup-type", "host", "--backup-id", id)
		if out, err := cmd.CombinedOutput(); err != nil {
			return Snapshot{}, fmt.Errorf("proxmox-backup-client: %s", lastLine(string(out), err))
		}
		s, err := m.PBS.latest(ctx, t, "host/"+id)
		if err != nil {
			return Snapshot{}, err
		}
		return Snapshot{ID: s.name(), BytesTotal: s.Size}, nil
	}
	return Snapshot{}, fmt.Errorf("a PBS destination holds whole guests and host paths; send volumes and databases to another destination")
}

func (m *Manager) pbsRestore(ctx context.Context, repo *agentv1.BackupRepo, snapshot string, src, target *agentv1.BackupSource, include []string, inPlace bool) error {
	if !pbsSnapRe.MatchString(snapshot) {
		return fmt.Errorf("invalid snapshot id")
	}
	t, done, err := m.PBS.open(repo)
	if err != nil {
		return err
	}
	defer done()
	if target == nil {
		target = src
	}
	switch k := src.GetKind().(type) {
	case *agentv1.BackupSource_Guest:
		tg := target.GetGuest()
		if tg == nil || tg.GetKind() != k.Guest.GetKind() {
			return fmt.Errorf("the target is not the same kind as the snapshot")
		}
		store, err := m.PBS.ensureStorage(ctx, repo.GetId(), t)
		if err != nil {
			return err
		}
		cmd, err := m.Guests.RestoreCmd(ctx, tg, store+":backup/"+snapshot, inPlace && tg.GetVmid() == k.Guest.GetVmid())
		if err != nil {
			return err
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("restore: %s", lastLine(string(out), err))
		}
		return nil
	case *agentv1.BackupSource_HostPath:
		dest := k.HostPath
		if tp := target.GetHostPath(); tp != "" && (tp != k.HostPath || !inPlace) {
			if dest, err = m.allowedHostPath(tp); err != nil {
				return err
			}
		} else if dest, err = m.allowedHostPath(dest); err != nil {
			return err
		}
		args := []string{"restore", snapshot, "root.pxar", dest}
		for _, inc := range include {
			if strings.Contains(inc, "..") {
				return fmt.Errorf("invalid include")
			}
			args = append(args, "--pattern", strings.TrimPrefix(inc, k.HostPath))
		}
		if out, err := m.PBS.client(ctx, t, args...).CombinedOutput(); err != nil {
			return fmt.Errorf("restore: %s", lastLine(string(out), err))
		}
		return nil
	}
	return fmt.Errorf("a PBS destination holds whole guests and host paths")
}

// pbsForget prunes one group with the policy's keep flags, which PBS names as restic does.
func (m *Manager) pbsForget(ctx context.Context, repo *agentv1.BackupRepo, group string, keep []string) (map[string]any, error) {
	t, done, err := m.PBS.open(repo)
	if err != nil {
		return nil, err
	}
	defer done()
	if !regexp.MustCompile(`^(vm|ct|host)/[A-Za-z0-9_.-]{1,64}$`).MatchString(group) {
		return nil, fmt.Errorf("invalid PBS group")
	}
	if out, err := m.PBS.client(ctx, t, append([]string{"prune", group}, keep...)...).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("prune: %s", lastLine(string(out), err))
	}
	out, err := m.PBS.client(ctx, t, "snapshot", "list", group, "--output-format", "json").Output()
	if err != nil {
		return nil, fmt.Errorf("list snapshots: %v", err)
	}
	var snaps []pbsSnapshot
	if err := json.Unmarshal(out, &snaps); err != nil {
		return nil, fmt.Errorf("unreadable snapshot list: %w", err)
	}
	kept := make([]string, 0, len(snaps))
	for _, s := range snaps {
		kept = append(kept, s.name())
	}
	return map[string]any{"kept": kept}, nil
}

func (m *Manager) pbsCheck(ctx context.Context, repo *agentv1.BackupRepo) error {
	t, done, err := m.PBS.open(repo)
	if err != nil {
		return err
	}
	defer done()
	if out, err := m.PBS.client(ctx, t, "snapshot", "list", "--output-format", "json").CombinedOutput(); err != nil {
		return fmt.Errorf("PBS: %s", lastLine(string(out), err))
	}
	return nil
}

func lastLine(out string, fallback error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		if len(l) > 300 {
			l = l[:300]
		}
		return l
	}
	return fallback.Error()
}
