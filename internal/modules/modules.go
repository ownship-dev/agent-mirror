// Package modules hosts the binaries an org's apps add to the agent: it downloads each one,
// verifies it against the release key and keeps it running.
package modules

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// Caps a download so a bad URL can't fill the disk before the signature check.
const maxModuleBytes = 128 << 20

var (
	nameRE    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	versionRE = regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)
)

// Spec is one module the control plane wants running on this machine.
type Spec struct {
	Name      string
	Version   string
	URL       string
	Signature string // base64 ed25519 over SignedMessage(name, version, binary)
}

// SignedMessage binds a binary to its module and version, and can never equal an agent
// release's message, which starts with the version.
func SignedMessage(name, version string, data []byte) []byte {
	head := "module:" + name + "\n" + version + "\n"
	msg := make([]byte, 0, len(head)+len(data))
	return append(append(msg, head...), data...)
}

// Host installs and supervises modules under Dir. Only https URLs on AllowedHost are fetched.
type Host struct {
	Dir         string
	Key         ed25519.PublicKey
	AllowedHost string
	Client      *http.Client
	Log         *slog.Logger
	// Restart backoff; zero means the defaults.
	MinBackoff, MaxBackoff time.Duration

	mu      sync.Mutex
	running map[string]*supervisor
}

func (h *Host) validate(s Spec) error {
	if !nameRE.MatchString(s.Name) {
		return fmt.Errorf("module name %q is not allowed", s.Name)
	}
	if !versionRE.MatchString(s.Version) {
		return fmt.Errorf("module %s: version %q is not allowed", s.Name, s.Version)
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "https" || u.Host != h.AllowedHost || u.User != nil {
		return fmt.Errorf("module %s: only https://%s is fetched", s.Name, h.AllowedHost)
	}
	return nil
}

func (h *Host) binPath(s Spec) string { return filepath.Join(h.Dir, s.Name, s.Version, s.Name) }

// Sync makes the running set equal to want: installs and starts what is missing or of another
// version, stops the rest. A module that fails to install keeps its old version running.
func (h *Host) Sync(ctx context.Context, want []Spec) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.running == nil {
		h.running = map[string]*supervisor{}
	}
	var errs []error
	keep := map[string]bool{}
	for _, s := range want {
		if err := h.validate(s); err != nil {
			errs = append(errs, err)
			continue
		}
		keep[s.Name] = true
		if cur := h.running[s.Name]; cur != nil && cur.spec.Version == s.Version {
			continue
		}
		path, err := h.install(ctx, s)
		if err != nil {
			errs = append(errs, fmt.Errorf("module %s %s: %w", s.Name, s.Version, err))
			continue
		}
		if old := h.running[s.Name]; old != nil {
			old.stop()
		}
		h.running[s.Name] = h.start(s, path)
		h.prune(s)
	}
	for name, sup := range h.running {
		if !keep[name] {
			sup.stop()
			delete(h.running, name)
			_ = os.RemoveAll(filepath.Join(h.Dir, name))
		}
	}
	return errors.Join(errs...)
}

// Stop ends every module, as on agent shutdown.
func (h *Host) Stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for name, sup := range h.running {
		sup.stop()
		delete(h.running, name)
	}
}

// Running reports the version of each module being supervised.
func (h *Host) Running() map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]string{}
	for name, sup := range h.running {
		out[name] = sup.spec.Version
	}
	return out
}

func (h *Host) install(ctx context.Context, s Spec) (string, error) {
	path := h.binPath(s)
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", errors.New("malformed signature")
	}
	// Installed before: verified again, since anything with write access to the disk could swap it.
	if data, err := os.ReadFile(path); err == nil && ed25519.Verify(h.Key, SignedMessage(s.Name, s.Version, data), sig) {
		return path, nil
	}
	data, err := h.download(ctx, s.URL)
	if err != nil {
		return "", err
	}
	if !ed25519.Verify(h.Key, SignedMessage(s.Name, s.Version, data), sig) {
		return "", errors.New("signature does not verify")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return path, nil
}

// prune drops the module's other versions once the new one is running.
func (h *Host) prune(s Spec) {
	entries, err := os.ReadDir(filepath.Join(h.Dir, s.Name))
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Name() != s.Version {
			_ = os.RemoveAll(filepath.Join(h.Dir, s.Name, e.Name()))
		}
	}
}

func (h *Host) download(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	// A redirect could leave the allowed host.
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noRedirect.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download failed: %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxModuleBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxModuleBytes {
		return nil, fmt.Errorf("module exceeds %d byte limit", maxModuleBytes)
	}
	return data, nil
}
