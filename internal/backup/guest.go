package backup

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// Guests reaches whole Proxmox guests through vzdump and the restore tools of this node.
type Guests struct {
	// ConfDir is /etc/pve/local, where this node's guests have their config.
	ConfDir string
	Command func(ctx context.Context, name string, args ...string) *exec.Cmd
}

func NewGuests() *Guests {
	return &Guests{ConfDir: "/etc/pve/local", Command: exec.CommandContext}
}

func (g *Guests) confPath(guest *agentv1.GuestSource) (string, error) {
	if guest.GetVmid() < 100 {
		return "", fmt.Errorf("invalid vmid")
	}
	dir := map[string]string{"lxc": "lxc", "vm": "qemu-server"}[guest.GetKind()]
	if dir == "" {
		return "", fmt.Errorf("a guest is an lxc or a vm")
	}
	return g.ConfDir + "/" + dir + "/" + strconv.Itoa(int(guest.GetVmid())) + ".conf", nil
}

func (g *Guests) exists(guest *agentv1.GuestSource) (bool, error) {
	conf, err := g.confPath(guest)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(conf)
	return err == nil, nil
}

// DumpCmd streams an uncompressed vzdump, so restic deduplicates it across runs.
func (g *Guests) DumpCmd(ctx context.Context, guest *agentv1.GuestSource) (*exec.Cmd, error) {
	ok, err := g.exists(guest)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("guest %d is not on this node; vzdump only reaches local guests", guest.GetVmid())
	}
	return g.Command(ctx, "vzdump", strconv.Itoa(int(guest.GetVmid())), "--stdout", "--mode", "snapshot", "--compress", "0"), nil
}

// RestoreCmd restores archive ("-" for stdin, or a PBS volume id) into the target vmid; an
// existing guest is replaced only when overwrite is set, which a restore in place asks for.
func (g *Guests) RestoreCmd(ctx context.Context, target *agentv1.GuestSource, archive string, overwrite bool, extra ...string) (*exec.Cmd, error) {
	ok, err := g.exists(target)
	if err != nil {
		return nil, err
	}
	if ok && !overwrite {
		return nil, fmt.Errorf("guest %d already exists; restore it in place or pick a free vmid", target.GetVmid())
	}
	id := strconv.Itoa(int(target.GetVmid()))
	var args []string
	name := "qmrestore"
	if target.GetKind() == "lxc" {
		name, args = "pct", []string{"restore", id, archive}
	} else {
		args = []string{archive, id}
	}
	if overwrite {
		args = append(args, "--force", "1")
	}
	return g.Command(ctx, name, append(args, extra...)...), nil
}
