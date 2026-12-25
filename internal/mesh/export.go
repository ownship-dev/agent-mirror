package mesh

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

type export struct {
	spec *agentv1.MeshExport
	ln   net.Listener
}

// applyExports opens a mesh port per export; a changed spec is reopened, a missing one closed.
func (m *Mesh) applyExports(specs []*agentv1.MeshExport) {
	m.devMu.Lock()
	defer m.devMu.Unlock()
	want := map[string]*agentv1.MeshExport{}
	for _, s := range specs {
		if s.GetId() != "" && s.GetPort() > 0 && s.GetPort() <= 65535 {
			want[s.GetId()] = s
		}
	}
	for id, e := range m.exports {
		if s, ok := want[id]; !ok || !sameExport(s, e.spec) {
			e.ln.Close()
			delete(m.exports, id)
		}
	}
	if m.tnet == nil {
		return
	}
	for id, s := range want {
		if _, ok := m.exports[id]; ok {
			continue
		}
		ln, err := m.tnet.ListenTCPAddrPort(netip.AddrPortFrom(m.selfIP, uint16(s.GetPort())))
		if err != nil {
			m.cfg.Log.Warn("mesh: export not opened", "export_id", id, "port", s.GetPort(), "err", err)
			continue
		}
		e := &export{spec: s, ln: ln}
		m.exports[id] = e
		go m.serveExport(e)
	}
}

func sameExport(a, b *agentv1.MeshExport) bool {
	return a.GetPort() == b.GetPort() && a.GetTargetWorkloadId() == b.GetTargetWorkloadId() &&
		a.GetTargetPort() == b.GetTargetPort() && a.GetHostTarget() == b.GetHostTarget() &&
		slices.Equal(a.GetAllowedMachineIds(), b.GetAllowedMachineIds())
}

func (m *Mesh) serveExport(e *export) {
	for {
		c, err := e.ln.Accept()
		if err != nil {
			return
		}
		go m.handleExport(e.spec, c)
	}
}

// handleExport admits only the machines the export names, recognised by their mesh address.
func (m *Mesh) handleExport(s *agentv1.MeshExport, c net.Conn) {
	defer c.Close()
	from, ok := m.machineAt(c.RemoteAddr())
	if !ok || !slices.Contains(s.GetAllowedMachineIds(), from) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target := s.GetHostTarget()
	if target == "" {
		if m.cfg.DialWorkload == nil {
			return
		}
		addr, err := m.cfg.DialWorkload(ctx, s.GetTargetWorkloadId(), s.GetTargetPort())
		if err != nil {
			m.cfg.Log.Warn("mesh: export target unavailable", "export_id", s.GetId(), "err", err)
			return
		}
		target = addr
	}
	var d net.Dialer
	up, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return
	}
	defer up.Close()
	splice(c, up)
}

func (m *Mesh) machineAt(a net.Addr) (string, bool) {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, p := range m.peers {
		if p.ip == ap.Addr().Unmap() {
			return id, true
		}
	}
	return "", false
}
