package executors

import (
	"context"
	"fmt"
	"net"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
	"github.com/ownship/agent/internal/linkbridge"
)

// RemoteLinker reaches a link target on another machine through the private network: a bridge
// port the source workload alone may use, forwarded to the peer's export.
type RemoteLinker interface {
	RemoteLinkAddr(ctx context.Context, sourceWorkloadID string, sourceEngine EngineKind, imp *agentv1.MeshImport) (string, error)
	EnableMeshLinks(statePath string, dial linkbridge.PeerDialer) error
}

var (
	_ RemoteLinker = (*LocalDocker)(nil)
	_ RemoteLinker = (*ProxmoxLXC)(nil)
)

func remoteKey(listen, source string, imp *agentv1.MeshImport) (linkbridge.Key, error) {
	if imp.GetPeerMachineId() == "" || imp.GetPeerPort() == 0 || imp.GetPeerPort() > 65535 {
		return linkbridge.Key{}, fmt.Errorf("remote link %s is incomplete", imp.GetId())
	}
	return linkbridge.Key{Source: listen, From: source, Peer: imp.GetPeerMachineId(), Port: imp.GetPeerPort()}, nil
}

func (o *LocalDocker) EnableMeshLinks(_ string, dial linkbridge.PeerDialer) error {
	if o.bridge == nil {
		return fmt.Errorf("the link bridge is off")
	}
	o.bridge.SetPeerDialer(dial)
	return nil
}

// RemoteLinkAddr listens where the source engine's containers reach the host, as a cross-engine link does.
func (o *LocalDocker) RemoteLinkAddr(ctx context.Context, sourceWorkloadID string, sourceEngine EngineKind, imp *agentv1.MeshImport) (string, error) {
	if o.bridge == nil {
		return "", fmt.Errorf("the link bridge is off")
	}
	listen, advertise, err := o.bridgeListen(ctx, normalizeKind(sourceEngine))
	if err != nil {
		return "", err
	}
	k, err := remoteKey(listen, sourceWorkloadID, imp)
	if err != nil {
		return "", err
	}
	p, err := o.bridge.Ensure(k)
	if err != nil {
		return "", fmt.Errorf("link bridge: %w", err)
	}
	return fmt.Sprintf("http://%s:%d", advertise, p), nil
}

// EnableMeshLinks opens a bridge on the host address the guests reach and reopens saved links.
func (o *ProxmoxLXC) EnableMeshLinks(statePath string, dial linkbridge.PeerDialer) error {
	o.meshLinks = linkbridge.New(statePath, nil, o.meshAllow)
	o.meshLinks.SetPeerDialer(dial)
	return o.meshLinks.Resume()
}

func (o *ProxmoxLXC) RemoteLinkAddr(ctx context.Context, sourceWorkloadID string, _ EngineKind, imp *agentv1.MeshImport) (string, error) {
	if o.meshLinks == nil {
		return "", fmt.Errorf("the private network is off on this machine")
	}
	host, err := hostPrimaryIP()
	if err != nil {
		return "", err
	}
	k, err := remoteKey(host, sourceWorkloadID, imp)
	if err != nil {
		return "", err
	}
	p, err := o.meshLinks.Ensure(k)
	if err != nil {
		return "", fmt.Errorf("link bridge: %w", err)
	}
	return fmt.Sprintf("http://%s:%d", host, p), nil
}

// meshAllow admits only the source guest's current address.
func (o *ProxmoxLXC) meshAllow(k linkbridge.Key, peer net.Addr) bool {
	tcp, ok := peer.(*net.TCPAddr)
	if !ok || k.From == "" {
		return false
	}
	ref, ok := o.guestFor(k.From)
	if !ok {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ip, err := ref.g.IP(ctx, ref.vmid)
	return err == nil && net.ParseIP(ip).Equal(tcp.IP)
}
