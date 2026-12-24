package backup

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// Verify proves a snapshot restores: every byte is read back (restic checks each blob), and a
// database is loaded into a throwaway engine, a guest booted with its network removed.
func (m *Manager) Verify(ctx context.Context, repo Repo, snapshot string, src *agentv1.BackupSource) (map[string]any, error) {
	if !snapRe.MatchString(snapshot) {
		return nil, fmt.Errorf("invalid snapshot id")
	}
	var args []string
	if p, ok := src.GetKind().(*agentv1.BackupSource_HostPath); ok {
		path, err := cleanAbs(p.HostPath)
		if err != nil {
			return nil, err
		}
		args = []string{"dump", "--archive", "tar", snapshot, path}
	} else {
		name, err := stdinName(src)
		if err != nil {
			return nil, err
		}
		args = []string{"dump", snapshot, "/" + name}
	}
	data, wait, err := m.Restic.Stream(ctx, repo, args...)
	if err != nil {
		return nil, err
	}
	var detail map[string]any
	switch k := src.GetKind().(type) {
	case *agentv1.BackupSource_Database:
		var found string
		found, err = m.Host.VerifyDump(ctx, k.Database.GetWorkloadId(), k.Database.GetService().GetEngine(), data)
		detail = map[string]any{"check": "loaded into a throwaway " + k.Database.GetService().GetEngine(), "found": found}
	case *agentv1.BackupSource_Guest:
		detail, err = m.Guests.Verify(ctx, k.Guest, "-", data)
	default:
		var files, size uint64
		files, size, err = countTar(data)
		detail = map[string]any{"check": "read back every file", "files": files, "bytes": size}
	}
	_, _ = io.Copy(io.Discard, data)
	if werr := wait(); werr != nil && err == nil {
		err = werr
	}
	if err != nil {
		return nil, err
	}
	return detail, nil
}

func countTar(r io.Reader) (files, size uint64, err error) {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files, size, nil
		}
		if err != nil {
			return files, size, fmt.Errorf("unreadable archive: %v", err)
		}
		n, err := io.Copy(io.Discard, tr)
		if err != nil {
			return files, size, fmt.Errorf("unreadable %s: %v", h.Name, err)
		}
		if h.Typeflag == tar.TypeReg {
			files++
		}
		size += uint64(n)
	}
}

var netKeyRe = regexp.MustCompile(`(?m)^(net\d+):`)

// BootWait is how long a restored guest has to come up; tests shorten it.
var BootWait = 5 * time.Minute

// Verify restores a guest to a free vmid with fresh MACs and no network, boots it, then
// destroys it whatever happened.
func (g *Guests) Verify(ctx context.Context, src *agentv1.GuestSource, archive string, stdin io.Reader) (map[string]any, error) {
	tool := map[string]string{"lxc": "pct", "vm": "qm"}[src.GetKind()]
	if tool == "" {
		return nil, fmt.Errorf("a guest is an lxc or a vm")
	}
	out, err := g.Command(ctx, "pvesh", "get", "/cluster/nextid").Output()
	if err != nil {
		return nil, fmt.Errorf("no free vmid: %v", err)
	}
	vmid, err := strconv.Atoi(strings.Trim(strings.TrimSpace(string(out)), `"`))
	if err != nil || vmid < 100 {
		return nil, fmt.Errorf("no free vmid")
	}
	id := strconv.Itoa(vmid)
	target := &agentv1.GuestSource{Vmid: uint32(vmid), Kind: src.GetKind()}
	restore, err := g.RestoreCmd(ctx, target, archive, false, "--unique", "1")
	if err != nil {
		return nil, err
	}
	restore.Stdin = stdin
	if out, err := restore.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("restore for the test: %s", lastLine(string(out), err))
	}
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
		defer cancel()
		_ = g.Command(c, tool, "stop", id).Run()
		_ = g.Command(c, tool, "destroy", id, "--purge", "1").Run()
	}()
	conf, err := g.Command(ctx, tool, "config", id).Output()
	if err != nil {
		return nil, fmt.Errorf("read the test guest's config: %v", err)
	}
	if keys := netKeyRe.FindAllStringSubmatch(string(conf), -1); len(keys) > 0 {
		names := make([]string, 0, len(keys))
		for _, k := range keys {
			names = append(names, k[1])
		}
		if out, err := g.Command(ctx, tool, "set", id, "--delete", strings.Join(names, ",")).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("remove the test guest's network: %s", lastLine(string(out), err))
		}
	}
	if out, err := g.Command(ctx, tool, "start", id).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("the restored guest did not start: %s", lastLine(string(out), err))
	}
	probe := []string{"exec", id, "--", "true"}
	if tool == "qm" {
		probe = []string{"guest", "cmd", id, "ping"}
		if !strings.Contains(string(conf), "agent: 1") && !strings.Contains(string(conf), "agent: enabled=1") {
			// No guest agent to ask, so a guest still running after a minute counts as booted.
			time.Sleep(min(time.Minute, BootWait))
			st, err := g.Command(ctx, tool, "status", id).Output()
			if err != nil || !strings.Contains(string(st), "running") {
				return nil, fmt.Errorf("the restored guest stopped after booting")
			}
			return map[string]any{"check": "booted without network", "vmid": vmid, "guestAgent": false}, nil
		}
	}
	deadline := time.Now().Add(BootWait)
	for {
		if g.Command(ctx, tool, probe...).Run() == nil {
			return map[string]any{"check": "booted without network", "vmid": vmid, "guestAgent": tool == "qm"}, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return nil, fmt.Errorf("the restored guest did not answer within %s", BootWait)
		}
		time.Sleep(5 * time.Second)
	}
}
