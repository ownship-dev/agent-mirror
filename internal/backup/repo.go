package backup

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// Repo is an opened restic repository; Close removes the password file and unmounts shares.
type Repo struct {
	URL          string
	Options      []string
	Env          []string
	PasswordFile string
	closers      []func()
}

func (r *Repo) Close() {
	for i := len(r.closers) - 1; i >= 0; i-- {
		r.closers[i]()
	}
	r.closers = nil
}

var (
	repoIDRe   = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	serverRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:\[\]-]{0,252}$`)
	shareRe    = regexp.MustCompile(`^[A-Za-z0-9/._ -]{1,255}$`)
	mountOptRe = regexp.MustCompile(`^[A-Za-z0-9=,._-]{0,255}$`)
)

// Opener opens repositories; mount and the control plane address are swapped in tests.
type Opener struct {
	WorkDir         string
	ControlPlaneURL string
	Mount           func(ctx context.Context, args ...string) error
	Unmount         func(dir string) error
	relay           relayProxies
}

func NewOpener(workDir, controlPlaneURL string) *Opener {
	return &Opener{
		WorkDir:         workDir,
		ControlPlaneURL: controlPlaneURL,
		Mount: func(ctx context.Context, args ...string) error {
			if out, err := exec.CommandContext(ctx, "mount", args...).CombinedOutput(); err != nil {
				return fmt.Errorf("mount: %s", firstLine(string(out), err))
			}
			return nil
		},
		Unmount: func(dir string) error { return exec.Command("umount", dir).Run() },
	}
}

// Open builds the restic URL and environment. Secrets go into 0600 files or the child's env.
func (o *Opener) Open(ctx context.Context, p *agentv1.BackupRepo) (Repo, error) {
	if !repoIDRe.MatchString(p.GetId()) {
		return Repo{}, fmt.Errorf("invalid repository id")
	}
	if len(p.GetPassword()) == 0 {
		return Repo{}, fmt.Errorf("the repository has no password")
	}
	var r Repo
	pw, err := o.secretFile("pw", p.GetPassword())
	if err != nil {
		return Repo{}, err
	}
	r.PasswordFile = pw
	r.closers = append(r.closers, func() { _ = os.Remove(pw) })
	if err := o.target(ctx, p, &r); err != nil {
		r.Close()
		return Repo{}, err
	}
	return r, nil
}

func (o *Opener) target(ctx context.Context, p *agentv1.BackupRepo, r *Repo) error {
	sub := "ownship/" + p.GetId()
	switch t := p.GetTarget().(type) {
	case *agentv1.BackupRepo_S3:
		s3 := t.S3
		if s3.GetBucket() == "" || strings.ContainsAny(s3.GetBucket(), "/ ") {
			return fmt.Errorf("invalid bucket")
		}
		r.Env = append(r.Env, "AWS_ACCESS_KEY_ID="+s3.GetAccessKeyId(), "AWS_SECRET_ACCESS_KEY="+s3.GetSecretAccessKey())
		if s3.GetRegion() != "" {
			r.Env = append(r.Env, "AWS_DEFAULT_REGION="+s3.GetRegion())
		}
		if s3.GetRelayToken() != "" {
			return o.relayTarget(ctx, s3, sub, r)
		}
		u, err := url.Parse(s3.GetEndpoint())
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return fmt.Errorf("invalid s3 endpoint")
		}
		r.URL = fmt.Sprintf("s3:%s://%s/%s/%s", u.Scheme, u.Host, s3.GetBucket(), sub)
		if s3.GetForcePathStyle() {
			r.Options = append(r.Options, "-o", "s3.bucket-lookup=path")
		}
		return nil
	case *agentv1.BackupRepo_LocalPath:
		dir, err := cleanAbs(t.LocalPath)
		if err != nil {
			return err
		}
		r.URL = filepath.Join(dir, sub)
		return nil
	case *agentv1.BackupRepo_Nfs:
		dir, err := o.mountShare(ctx, p.GetId(), "nfs", t.Nfs, r)
		if err != nil {
			return err
		}
		r.URL = filepath.Join(dir, sub)
		return nil
	case *agentv1.BackupRepo_Smb:
		dir, err := o.mountShare(ctx, p.GetId(), "cifs", t.Smb, r)
		if err != nil {
			return err
		}
		r.URL = filepath.Join(dir, sub)
		return nil
	case *agentv1.BackupRepo_Pbs:
		return fmt.Errorf("a PBS destination is not a restic repository")
	default:
		return fmt.Errorf("the repository has no destination")
	}
}

func cleanAbs(p string) (string, error) {
	if !filepath.IsAbs(p) || strings.Contains(p, "..") {
		return "", fmt.Errorf("the path must be absolute")
	}
	return filepath.Clean(p), nil
}

func (o *Opener) mountShare(ctx context.Context, id, fstype string, s *agentv1.NetShare, r *Repo) (string, error) {
	if !serverRe.MatchString(s.GetServer()) || !shareRe.MatchString(s.GetShare()) || !mountOptRe.MatchString(s.GetOptions()) {
		return "", fmt.Errorf("invalid %s share", fstype)
	}
	dir := filepath.Join(o.WorkDir, "mnt", id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if mounted(dir) {
		return dir, nil
	}
	var args []string
	if fstype == "nfs" {
		args = []string{"-t", "nfs", s.GetServer() + ":" + s.GetShare(), dir}
		if s.GetOptions() != "" {
			args = append(args, "-o", s.GetOptions())
		}
	} else {
		creds, err := o.secretFile("smb", []byte("username="+s.GetUsername()+"\npassword="+s.GetPassword()+"\n"))
		if err != nil {
			return "", err
		}
		defer os.Remove(creds)
		opts := "credentials=" + creds
		if s.GetOptions() != "" {
			opts += "," + s.GetOptions()
		}
		args = []string{"-t", "cifs", "//" + s.GetServer() + "/" + strings.TrimPrefix(s.GetShare(), "/"), dir, "-o", opts}
	}
	if err := o.Mount(ctx, args...); err != nil {
		return "", err
	}
	r.closers = append(r.closers, func() { _ = o.Unmount(dir) })
	return dir, nil
}

func mounted(dir string) bool {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fields := strings.Fields(sc.Text()); len(fields) > 4 && fields[4] == dir {
			return true
		}
	}
	return false
}

func (o *Opener) secretFile(prefix string, data []byte) (string, error) {
	dir := filepath.Join(o.WorkDir, "tmp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, prefix+"-*")
	if err != nil {
		return "", err
	}
	if err := f.Chmod(0o600); err == nil {
		_, err = f.Write(data)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// Per-repository locks: restic would wait on its own lock anyway, but prune needs it exclusive.
var repoLocks sync.Map

func Lock(repoID string) func() {
	v, _ := repoLocks.LoadOrStore(repoID, &sync.Mutex{})
	m := v.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}

func firstLine(out string, fallback error) string {
	out = strings.TrimSpace(out)
	if out == "" {
		return fallback.Error()
	}
	line := strings.SplitN(out, "\n", 2)[0]
	if len(line) > 300 {
		line = line[:300]
	}
	return line
}
