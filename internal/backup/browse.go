package backup

import (
	"archive/tar"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

const (
	downloadChunk  = 256 << 10
	downloadWindow = 32
	browseMax      = 500
)

// Emit sends an event on the live channel.
type Emit func(*agentv1.Event) error

type downloads struct {
	mu      sync.Mutex
	credits map[string]chan uint32
}

func (d *downloads) open(id string) chan uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.credits == nil {
		d.credits = map[string]chan uint32{}
	}
	ch := make(chan uint32, 64)
	d.credits[id] = ch
	return ch
}

func (d *downloads) close(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.credits, id)
}

// Credit lets a download send more chunks; an unknown id is ignored.
func (m *Manager) Credit(c *agentv1.SnapshotDownloadCredit) {
	m.downloads.mu.Lock()
	ch := m.downloads.credits[c.GetRequestId()]
	m.downloads.mu.Unlock()
	if ch != nil {
		select {
		case ch <- c.GetChunks():
		default:
		}
	}
}

// tarMember splits "/data.tar/dir/file" into the archive and the path inside it.
func tarMember(p string) (archive, inside string, ok bool) {
	p = path.Clean("/" + p)
	parts := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)
	if !strings.HasSuffix(parts[0], ".tar") {
		return "", "", false
	}
	if len(parts) == 2 {
		inside = parts[1]
	}
	return "/" + parts[0], inside, true
}

type lsNode struct {
	StructType string    `json:"struct_type"`
	Path       string    `json:"path"`
	Type       string    `json:"type"`
	Size       uint64    `json:"size"`
	Mtime      time.Time `json:"mtime"`
}

// Browse lists one directory of a snapshot, a level inside a volume's tar included.
func (m *Manager) Browse(ctx context.Context, cmd *agentv1.SnapshotBrowse, emit Emit) error {
	res := &agentv1.SnapshotBrowseResult{RequestId: cmd.GetRequestId()}
	entries, next, err := m.browse(ctx, cmd)
	if err != nil {
		res.Error = err.Error()
	} else {
		res.Entries, res.NextAfter = entries, next
	}
	return emit(&agentv1.Event{Payload: &agentv1.Event_SnapshotBrowseResult{SnapshotBrowseResult: res}})
}

func (m *Manager) browse(ctx context.Context, cmd *agentv1.SnapshotBrowse) ([]*agentv1.BrowseEntry, string, error) {
	if !snapRe.MatchString(cmd.GetSnapshotId()) || strings.Contains(cmd.GetPath(), "..") {
		return nil, "", fmt.Errorf("invalid snapshot or path")
	}
	r, err := m.restic(ctx)
	if err != nil {
		return nil, "", err
	}
	repo, err := m.Opener.Open(ctx, cmd.GetRepo())
	if err != nil {
		return nil, "", err
	}
	defer repo.Close()
	limit := int(cmd.GetLimit())
	if limit <= 0 || limit > browseMax {
		limit = browseMax
	}
	dir := path.Clean("/" + cmd.GetPath())
	var all []*agentv1.BrowseEntry
	if archive, inside, ok := tarMember(dir); ok {
		all, err = m.listTar(ctx, r, repo, cmd.GetSnapshotId(), archive, inside)
	} else {
		all, err = listDir(ctx, r, repo, cmd.GetSnapshotId(), dir)
	}
	if err != nil {
		return nil, "", err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Path < all[j].Path })
	var page []*agentv1.BrowseEntry
	for _, e := range all {
		if cmd.GetAfter() != "" && e.Path <= cmd.GetAfter() {
			continue
		}
		if len(page) == limit {
			return page, page[len(page)-1].Path, nil
		}
		page = append(page, e)
	}
	return page, "", nil
}

func listDir(ctx context.Context, r *Restic, repo Repo, snap, dir string) ([]*agentv1.BrowseEntry, error) {
	out, err := r.Run(ctx, repo, nil, "ls", "--json", snap, dir)
	if err != nil {
		return nil, err
	}
	var all []*agentv1.BrowseEntry
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var n lsNode
		if json.Unmarshal(sc.Bytes(), &n) != nil || n.StructType != "node" || n.Path == dir || path.Dir(n.Path) != dir {
			continue
		}
		all = append(all, &agentv1.BrowseEntry{Path: n.Path, Type: n.Type, Size: n.Size, MtimeUnix: n.Mtime.Unix()})
	}
	return all, nil
}

// listTar reads a volume's tar once and keeps the entries directly under inside.
func (m *Manager) listTar(ctx context.Context, r *Restic, repo Repo, snap, archive, inside string) ([]*agentv1.BrowseEntry, error) {
	data, wait, err := r.Stream(ctx, repo, "dump", snap, archive)
	if err != nil {
		return nil, err
	}
	defer func() { _, _ = io.Copy(io.Discard, data); _ = wait() }()
	seen := map[string]*agentv1.BrowseEntry{}
	tr := tar.NewReader(data)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("unreadable archive: %v", err)
		}
		name := strings.Trim(path.Clean("/"+h.Name), "/")
		rel := name
		if inside != "" {
			if !strings.HasPrefix(name, inside+"/") {
				continue
			}
			rel = strings.TrimPrefix(name, inside+"/")
		}
		if rel == "" || rel == "." {
			continue
		}
		first, rest, deeper := strings.Cut(rel, "/")
		full := archive + "/" + strings.TrimPrefix(path.Join(inside, first), "/")
		if deeper && rest != "" {
			if seen[full] == nil {
				seen[full] = &agentv1.BrowseEntry{Path: full, Type: "dir"}
			}
			continue
		}
		t := "file"
		if h.Typeflag == tar.TypeDir {
			t = "dir"
		} else if h.Typeflag == tar.TypeSymlink {
			t = "symlink"
		}
		seen[full] = &agentv1.BrowseEntry{Path: full, Type: t, Size: uint64(h.Size), MtimeUnix: h.ModTime.Unix()}
	}
	all := make([]*agentv1.BrowseEntry, 0, len(seen))
	for _, e := range seen {
		all = append(all, e)
	}
	return all, nil
}

// Download streams a file, or a directory as tar, in chunks the browser acknowledges.
func (m *Manager) Download(ctx context.Context, cmd *agentv1.SnapshotDownload, emit Emit) error {
	id := cmd.GetRequestId()
	credits := m.downloads.open(id)
	defer m.downloads.close(id)
	fail := func(err error) error {
		return emit(&agentv1.Event{Payload: &agentv1.Event_SnapshotChunk{SnapshotChunk: &agentv1.SnapshotChunk{RequestId: id, Eof: true, Error: err.Error()}}})
	}
	if !snapRe.MatchString(cmd.GetSnapshotId()) || strings.Contains(cmd.GetPath(), "..") {
		return fail(fmt.Errorf("invalid snapshot or path"))
	}
	r, err := m.restic(ctx)
	if err != nil {
		return fail(err)
	}
	repo, err := m.Opener.Open(ctx, cmd.GetRepo())
	if err != nil {
		return fail(err)
	}
	defer repo.Close()
	p := path.Clean("/" + cmd.GetPath())
	src, wait, err := m.downloadStream(ctx, r, repo, cmd.GetSnapshotId(), p)
	if err != nil {
		return fail(err)
	}
	window := uint32(downloadWindow)
	buf := make([]byte, downloadChunk)
	for {
		for window == 0 {
			select {
			case n := <-credits:
				window += n
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Minute):
				return fail(fmt.Errorf("the download stalled"))
			}
		}
		n, rerr := io.ReadFull(src, buf)
		if n > 0 {
			if err := emit(&agentv1.Event{Payload: &agentv1.Event_SnapshotChunk{SnapshotChunk: &agentv1.SnapshotChunk{RequestId: id, Data: append([]byte(nil), buf[:n]...)}}}); err != nil {
				return err
			}
			window--
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
				return fail(rerr)
			}
			if err := wait(); err != nil {
				return fail(err)
			}
			return emit(&agentv1.Event{Payload: &agentv1.Event_SnapshotChunk{SnapshotChunk: &agentv1.SnapshotChunk{RequestId: id, Eof: true}}})
		}
	}
}

func (m *Manager) downloadStream(ctx context.Context, r *Restic, repo Repo, snap, p string) (io.Reader, func() error, error) {
	if archive, inside, ok := tarMember(p); ok && inside != "" {
		data, wait, err := r.Stream(ctx, repo, "dump", snap, archive)
		if err != nil {
			return nil, nil, err
		}
		tr := tar.NewReader(data)
		for {
			h, err := tr.Next()
			if err != nil {
				_, _ = io.Copy(io.Discard, data)
				_ = wait()
				return nil, nil, fmt.Errorf("%s is not in the archive", inside)
			}
			if strings.Trim(path.Clean("/"+h.Name), "/") == inside && h.Typeflag == tar.TypeReg {
				return tr, func() error { _, _ = io.Copy(io.Discard, data); return wait() }, nil
			}
		}
	}
	// restic dump writes a directory as tar and a file as itself.
	return r.Stream(ctx, repo, "dump", "--archive", "tar", snap, p)
}
