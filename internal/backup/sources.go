package backup

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// Snapshot is what restic's summary says about a finished take.
type Snapshot struct {
	ID                        string
	BytesTotal, BytesAdded, N uint64
}

var (
	volumeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	engineRe = regexp.MustCompile(`^[a-z0-9]{1,32}$`)
	tagRe    = regexp.MustCompile(`^[A-Za-z0-9=:._-]{1,128}$`)
	snapRe   = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
)

var errInvalidSnapshot = fmt.Errorf("invalid snapshot id")

// stdinName is the one file a streamed source becomes inside its snapshot.
func stdinName(src *agentv1.BackupSource) (string, error) {
	switch k := src.GetKind().(type) {
	case *agentv1.BackupSource_Volume:
		if !volumeRe.MatchString(k.Volume.GetVolumeName()) {
			return "", fmt.Errorf("invalid volume name")
		}
		return k.Volume.GetVolumeName() + ".tar", nil
	case *agentv1.BackupSource_Database:
		if !engineRe.MatchString(k.Database.GetService().GetEngine()) {
			return "", fmt.Errorf("invalid engine")
		}
		return k.Database.GetService().GetEngine() + ".dump", nil
	case *agentv1.BackupSource_Guest:
		ext := "vma"
		if k.Guest.GetKind() == "lxc" {
			ext = "tar"
		}
		return fmt.Sprintf("vzdump-%s-%d.%s", k.Guest.GetKind(), k.Guest.GetVmid(), ext), nil
	}
	return "", fmt.Errorf("not a streamed source")
}

// Take backs a source up into repo. A source that fails after restic stored the stream has
// its snapshot forgotten, so a half-read volume never becomes a restore point.
func (m *Manager) Take(ctx context.Context, repo Repo, src *agentv1.BackupSource, tags []string) (Snapshot, error) {
	args := []string{"backup", "--json", "--host", "ownship"}
	for _, t := range tags {
		if !tagRe.MatchString(t) {
			return Snapshot{}, fmt.Errorf("invalid tag")
		}
		args = append(args, "--tag", t)
	}
	if p, ok := src.GetKind().(*agentv1.BackupSource_HostPath); ok {
		path, err := m.allowedHostPath(p.HostPath)
		if err != nil {
			return Snapshot{}, err
		}
		out, err := m.Restic.Run(ctx, repo, nil, append(args, "--", path)...)
		if err != nil {
			return Snapshot{}, err
		}
		return parseSummary(out)
	}
	name, err := stdinName(src)
	if err != nil {
		return Snapshot{}, err
	}
	stream, wait, err := m.sourceStream(ctx, src)
	if err != nil {
		return Snapshot{}, err
	}
	out, runErr := m.Restic.Run(ctx, repo, stream, append(args, "--stdin", "--stdin-filename", name)...)
	srcErr := wait()
	if runErr != nil {
		if srcErr != nil {
			return Snapshot{}, fmt.Errorf("source: %v", srcErr)
		}
		return Snapshot{}, runErr
	}
	snap, err := parseSummary(out)
	if err != nil {
		return Snapshot{}, err
	}
	if srcErr != nil {
		_, _ = m.Restic.Run(context.WithoutCancel(ctx), repo, nil, "forget", snap.ID)
		return Snapshot{}, fmt.Errorf("source: %v", srcErr)
	}
	return snap, nil
}

// sourceStream starts the command that produces a streamed source; wait reports its exit.
func (m *Manager) sourceStream(ctx context.Context, src *agentv1.BackupSource) (io.Reader, func() error, error) {
	switch k := src.GetKind().(type) {
	case *agentv1.BackupSource_Volume:
		cmd, err := m.Host.VolumeTarCmd(ctx, k.Volume.GetWorkloadId(), k.Volume.GetVolumeName())
		if err != nil {
			return nil, nil, err
		}
		return gunzipped(cmd)
	case *agentv1.BackupSource_Database:
		cmd, err := m.Host.DumpCmd(ctx, k.Database.GetWorkloadId(), k.Database.GetService().GetEngine())
		if err != nil {
			return nil, nil, err
		}
		return started(cmd)
	case *agentv1.BackupSource_Guest:
		cmd, err := m.Guests.DumpCmd(ctx, k.Guest)
		if err != nil {
			return nil, nil, err
		}
		return started(cmd)
	}
	return nil, nil, fmt.Errorf("not a streamed source")
}

func started(cmd *exec.Cmd) (io.Reader, func() error, error) {
	var stderr strings.Builder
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
			return errors.New(firstLine(stderr.String(), err))
		}
		return nil
	}, nil
}

// gunzipped turns a tar.gz command into the plain tar restic deduplicates well.
func gunzipped(cmd *exec.Cmd) (io.Reader, func() error, error) {
	out, wait, err := started(cmd)
	if err != nil {
		return nil, nil, err
	}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		zr, err := gzip.NewReader(bufio.NewReaderSize(out, 1<<20))
		if err == nil {
			_, err = io.Copy(pw, zr)
		}
		_ = pw.CloseWithError(err)
		// Drain, so a source blocked on a full pipe can exit.
		_, _ = io.Copy(io.Discard, out)
		done <- err
	}()
	return pr, func() error {
		gzErr := <-done
		if err := wait(); err != nil {
			return err
		}
		return gzErr
	}, nil
}

type summary struct {
	MessageType string `json:"message_type"`
	SnapshotID  string `json:"snapshot_id"`
	TotalBytes  uint64 `json:"total_bytes_processed"`
	DataAdded   uint64 `json:"data_added"`
	TotalFiles  uint64 `json:"total_files_processed"`
}

func parseSummary(out []byte) (Snapshot, error) {
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var s summary
		if json.Unmarshal(sc.Bytes(), &s) == nil && s.MessageType == "summary" && snapRe.MatchString(s.SnapshotID) {
			return Snapshot{ID: s.SnapshotID, BytesTotal: s.TotalBytes, BytesAdded: s.DataAdded, N: s.TotalFiles}, nil
		}
	}
	return Snapshot{}, fmt.Errorf("restic gave no summary")
}

var deniedRoots = []string{"/proc", "/sys", "/dev", "/run"}

// allowedHostPath mirrors core's hostPathAllowed, then refuses a symlink that leaves it.
func (m *Manager) allowedHostPath(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("a host path must be absolute")
	}
	clean := filepath.Clean(p)
	if err := m.denied(clean); err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("host path: %v", err)
	}
	if err := m.denied(real); err != nil {
		return "", err
	}
	return real, nil
}

func (m *Manager) denied(p string) error {
	if p == "/" {
		return fmt.Errorf("refusing to back up the whole filesystem")
	}
	roots := append(append([]string{}, deniedRoots...), m.DenyPaths...)
	for _, root := range roots {
		if p == root || strings.HasPrefix(p, root+"/") || strings.HasPrefix(root, p+"/") {
			return fmt.Errorf("refusing to back up %s", p)
		}
	}
	return nil
}

// Restore puts a snapshot back. A volume or database is replaced whole; a host path may be
// narrowed with include. A guest goes to target's vmid, over the source only when inPlace.
func (m *Manager) Restore(ctx context.Context, repo Repo, snapshot string, src, target *agentv1.BackupSource, include []string, inPlace bool) error {
	if !snapRe.MatchString(snapshot) {
		return fmt.Errorf("invalid snapshot id")
	}
	if target == nil {
		if !inPlace {
			return fmt.Errorf("a restore needs a target or in_place")
		}
		target = src
	}
	if p, ok := src.GetKind().(*agentv1.BackupSource_HostPath); ok {
		return m.restoreHostPath(ctx, repo, snapshot, p.HostPath, target, include, inPlace)
	}
	if len(include) > 0 {
		return fmt.Errorf("single files of a volume, database or guest are downloaded, not restored in place")
	}
	name, err := stdinName(src)
	if err != nil {
		return err
	}
	switch t := target.GetKind().(type) {
	case *agentv1.BackupSource_Volume:
		if _, ok := src.GetKind().(*agentv1.BackupSource_Volume); !ok {
			return fmt.Errorf("the target is not the same kind as the snapshot")
		}
		return m.withStopped(ctx, t.Volume.GetWorkloadId(), func() error {
			sink, err := m.Host.VolumeUntarCmd(ctx, t.Volume.GetWorkloadId(), t.Volume.GetVolumeName())
			if err != nil {
				return err
			}
			return m.dumpInto(ctx, repo, snapshot, name, sink, true)
		})
	case *agentv1.BackupSource_Database:
		if _, ok := src.GetKind().(*agentv1.BackupSource_Database); !ok {
			return fmt.Errorf("the target is not the same kind as the snapshot")
		}
		sink, stopFirst, err := m.Host.RestoreDumpCmd(ctx, t.Database.GetWorkloadId(), t.Database.GetService().GetEngine())
		if err != nil {
			return err
		}
		run := func() error { return m.dumpInto(ctx, repo, snapshot, name, sink, false) }
		if stopFirst {
			return m.withStopped(ctx, t.Database.GetWorkloadId(), run)
		}
		return run()
	case *agentv1.BackupSource_Guest:
		sg, ok := src.GetKind().(*agentv1.BackupSource_Guest)
		if !ok || sg.Guest.GetKind() != t.Guest.GetKind() {
			return fmt.Errorf("the target is not the same kind as the snapshot")
		}
		overwrite := inPlace && t.Guest.GetVmid() == sg.Guest.GetVmid()
		sink, err := m.Guests.RestoreCmd(ctx, t.Guest, "-", overwrite)
		if err != nil {
			return err
		}
		return m.dumpInto(ctx, repo, snapshot, name, sink, false)
	}
	return fmt.Errorf("unsupported restore target")
}

func (m *Manager) withStopped(ctx context.Context, wl string, fn func() error) error {
	if err := m.Host.Stop(ctx, wl); err != nil {
		return fmt.Errorf("stop workload: %w", err)
	}
	defer func() {
		startCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		_ = m.Host.Start(startCtx, wl)
	}()
	return fn()
}

// dumpInto streams one file of a snapshot into sink, gzipped when the sink takes tar.gz.
func (m *Manager) dumpInto(ctx context.Context, repo Repo, snapshot, name string, sink *exec.Cmd, gz bool) error {
	data, wait, err := m.Restic.Stream(ctx, repo, "dump", snapshot, "/"+name)
	if err != nil {
		return err
	}
	var in io.Reader = data
	if gz {
		pr, pw := io.Pipe()
		go func() {
			zw := gzip.NewWriter(pw)
			_, err := io.Copy(zw, data)
			if cerr := zw.Close(); err == nil {
				err = cerr
			}
			_ = pw.CloseWithError(err)
		}()
		in = pr
	}
	sink.Stdin = in
	out, sinkErr := sink.CombinedOutput()
	_, _ = io.Copy(io.Discard, data)
	if err := wait(); err != nil {
		return err
	}
	if sinkErr != nil {
		return fmt.Errorf("restore: %s", firstLine(string(out), sinkErr))
	}
	return nil
}

func (m *Manager) restoreHostPath(ctx context.Context, repo Repo, snapshot, path string, target *agentv1.BackupSource, include []string, inPlace bool) error {
	src, err := cleanAbs(path)
	if err != nil {
		return err
	}
	dest := "/"
	if t, ok := target.GetKind().(*agentv1.BackupSource_HostPath); !ok {
		return fmt.Errorf("a host path restores to a host path")
	} else if !inPlace || t.HostPath != path {
		// Elsewhere: restic recreates the full path under the target directory.
		if dest, err = m.allowedHostPath(t.HostPath); err != nil {
			return err
		}
		if st, err := os.Stat(dest); err != nil || !st.IsDir() {
			return fmt.Errorf("the target must be an existing directory")
		}
	}
	args := []string{"restore", snapshot, "--target", dest}
	if len(include) == 0 {
		include = []string{src}
	}
	for _, inc := range include {
		p, err := cleanAbs(inc)
		if err != nil || (p != src && !strings.HasPrefix(p, src+"/")) {
			return fmt.Errorf("include %q is outside the backed up path", inc)
		}
		args = append(args, "--include", p)
	}
	_, err = m.Restic.Run(ctx, repo, nil, args...)
	return err
}
