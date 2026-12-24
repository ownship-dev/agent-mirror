// Package backup runs Backup's jobs: restic for every destination but PBS, the Proxmox tools for PBS.
package backup

import (
	"bytes"
	"compress/bzip2"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ResticVersion is pinned; its upstream release hashes are compiled in, so a mirror can't swap it.
const ResticVersion = "0.20.0"

var resticSHA256 = map[string]string{
	"amd64": "0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7",
	"arm64": "1188daded239bccb5952a01d2ad33e77a0d3dc34f9d9fc1e7fdda618d44938ef",
}

// Our mirror first, then the upstream release; both serve the same .bz2 the hash names.
var resticSources = []string{
	"https://assets.ownship.dev/restic/%[1]s/restic_%[1]s_linux_%[2]s.bz2",
	"https://github.com/restic/restic/releases/download/v%[1]s/restic_%[1]s_linux_%[2]s.bz2",
}

const maxResticDownload = 64 << 20

// Restic runs one binary; tests point Path at a fake.
type Restic struct {
	Path     string
	CacheDir string
}

// Ensure returns the cached binary, downloading and verifying it on first use.
func Ensure(ctx context.Context, dir string) (*Restic, error) {
	arch := runtime.GOARCH
	want, ok := resticSHA256[arch]
	if !ok {
		return nil, fmt.Errorf("restic has no pinned build for %s", arch)
	}
	return ensureFrom(ctx, dir, arch, want, resticSources, http.DefaultClient)
}

func ensureFrom(ctx context.Context, dir, arch, want string, sources []string, client *http.Client) (*Restic, error) {
	bin := filepath.Join(dir, "restic-"+ResticVersion)
	r := &Restic{Path: bin, CacheDir: filepath.Join(dir, "restic-cache")}
	if st, err := os.Stat(bin); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
		return r, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var errs []string
	for _, src := range sources {
		raw, err := fetch(ctx, client, fmt.Sprintf(src, ResticVersion, arch))
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != want {
			errs = append(errs, "checksum mismatch from "+hostOf(src))
			continue
		}
		if err := install(bin, bzip2.NewReader(bytes.NewReader(raw))); err != nil {
			return nil, err
		}
		return r, nil
	}
	return nil, fmt.Errorf("could not get restic %s: %s", ResticVersion, strings.Join(errs, "; "))
}

func fetch(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", hostOf(url), res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, maxResticDownload))
}

func hostOf(url string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
	return strings.SplitN(s, "/", 2)[0]
}

// install writes through a temp file and renames, so a crash never leaves half a binary.
func install(bin string, r io.Reader) error {
	tmp, err := os.CreateTemp(filepath.Dir(bin), ".restic-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, io.LimitReader(r, 4*maxResticDownload)); err != nil {
		tmp.Close()
		return fmt.Errorf("unpack restic: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), bin)
}

// Every command waits up to 10 minutes for a lock another run holds, instead of failing.
var lockWait = []string{"--retry-lock", "10m"}

func (r *Restic) command(ctx context.Context, repo Repo, args ...string) *exec.Cmd {
	full := append([]string{"--repo", repo.URL}, lockWait...)
	full = append(full, repo.Options...)
	full = append(full, args...)
	cmd := exec.CommandContext(ctx, r.Path, full...)
	cmd.Env = append(os.Environ()[:0:0], "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root",
		"RESTIC_PASSWORD_FILE="+repo.PasswordFile, "RESTIC_CACHE_DIR="+r.CacheDir)
	cmd.Env = append(cmd.Env, repo.Env...)
	return cmd
}

// Run returns stdout; on failure the error carries restic's last stderr line.
func (r *Restic) Run(ctx context.Context, repo Repo, stdin io.Reader, args ...string) ([]byte, error) {
	cmd := r.command(ctx, repo, args...)
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), resticError(stderr.String(), err)
	}
	return stdout.Bytes(), nil
}

// Stream starts a command whose stdout the caller reads; wait reports how it ended.
func (r *Restic) Stream(ctx context.Context, repo Repo, args ...string) (io.ReadCloser, func() error, error) {
	cmd := r.command(ctx, repo, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return out, func() error {
		if err := cmd.Wait(); err != nil {
			return resticError(stderr.String(), err)
		}
		return nil
	}, nil
}

// ErrRepoMissing is restic's "repository does not exist", so a take can init and retry.
var ErrRepoMissing = errors.New("the repository is not initialised")

func resticError(stderr string, err error) error {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 10 {
		return ErrRepoMissing
	}
	if last == "" {
		return err
	}
	if len(last) > 500 {
		last = last[:500]
	}
	return errors.New(last)
}
