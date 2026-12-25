package mesh

import (
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// endpoint names a peer by machine id; the mesh, not WireGuard, picks the path to it.
type endpoint struct{ id string }

func (e *endpoint) ClearSrc()           {}
func (e *endpoint) SrcToString() string { return "" }
func (e *endpoint) DstToString() string { return e.id }
func (e *endpoint) DstToBytes() []byte  { return []byte(e.id) }
func (e *endpoint) DstIP() netip.Addr   { return netip.Addr{} }
func (e *endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

type relayFrame struct {
	from string
	data []byte
}

// bind carries WireGuard frames over one UDP socket or, until a direct path is proven, the gateway.
type bind struct {
	m       *Mesh
	mu      sync.Mutex
	udp     *net.UDPConn
	relayIn chan relayFrame
	closed  chan struct{}
}

func newBind(m *Mesh) *bind { return &bind{m: m} }

func (b *bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	u, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.udp = u
	b.relayIn = make(chan relayFrame, 256)
	b.closed = make(chan struct{})
	actual := uint16(u.LocalAddr().(*net.UDPAddr).Port)
	b.m.boundPort(actual)
	return []conn.ReceiveFunc{b.receiveUDP(u), b.receiveRelay(b.relayIn, b.closed)}, actual, nil
}

func (b *bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp == nil {
		return nil
	}
	err := b.udp.Close()
	close(b.closed)
	b.udp = nil
	return err
}

func (b *bind) SetMark(uint32) error { return nil }
func (b *bind) BatchSize() int       { return 1 }

func (b *bind) ParseEndpoint(s string) (conn.Endpoint, error) { return &endpoint{id: s}, nil }

func (b *bind) socket() *net.UDPConn {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.udp
}

func (b *bind) writeTo(data []byte, to netip.AddrPort) error {
	u := b.socket()
	if u == nil {
		return net.ErrClosed
	}
	_, err := u.WriteToUDPAddrPort(data, to)
	return err
}

func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	if direct, ok := b.m.directPath(e.id); ok {
		for _, buf := range bufs {
			if err := b.writeTo(buf, direct); err != nil {
				return err
			}
		}
		return nil
	}
	for _, buf := range bufs {
		b.m.relaySend(e.id, append([]byte(nil), buf...))
	}
	return nil
}

// deliver hands a relayed frame to WireGuard; a full queue drops it, as a congested link would.
func (b *bind) deliver(from string, data []byte) {
	b.mu.Lock()
	ch, closed := b.relayIn, b.closed
	b.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case <-closed:
	case ch <- relayFrame{from: from, data: data}:
	default:
	}
}

func (b *bind) receiveUDP(u *net.UDPConn) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, addr, err := u.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				return 0, err
			}
			addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
			pkt := packets[0][:n]
			switch {
			case isSTUN(pkt):
				b.m.onSTUN(pkt)
			case isProbe(pkt):
				b.m.onProbe(addr, pkt)
			default:
				// Only addresses a signed probe placed are taken; anything else is noise.
				id, ok := b.m.peerAt(addr)
				if !ok {
					continue
				}
				sizes[0], eps[0] = n, &endpoint{id: id}
				return 1, nil
			}
		}
	}
}

func (b *bind) receiveRelay(ch chan relayFrame, closed chan struct{}) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-closed:
			return 0, net.ErrClosed
		case f := <-ch:
			sizes[0] = copy(packets[0], f.data)
			eps[0] = &endpoint{id: f.from}
			return 1, nil
		}
	}
}
