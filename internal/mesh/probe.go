package mesh

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
)

// Probes ride the WireGuard socket; their first byte can't start a WireGuard message (1 to 4).
const (
	probeMagic = "OSMP"
	probePing  = byte(1)
	probePong  = byte(2)
	probeLen   = 4 + 1 + 32 + 16 + 16
	macLen     = 16
)

type probe struct {
	kind   byte
	sender Key
	nonce  [16]byte
}

func (p probe) marshal(key []byte) []byte {
	b := make([]byte, 0, probeLen)
	b = append(b, probeMagic...)
	b = append(b, p.kind)
	b = append(b, p.sender[:]...)
	b = append(b, p.nonce[:]...)
	return append(b, probeMAC(key, b)...)
}

func probeMAC(key, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(body)
	return m.Sum(nil)[:macLen]
}

func isProbe(b []byte) bool { return len(b) == probeLen && string(b[:4]) == probeMagic }

// parseProbe reads the header only; verify checks it came from the pair that shares key.
func parseProbe(b []byte) (probe, bool) {
	var p probe
	if !isProbe(b) || (b[4] != probePing && b[4] != probePong) {
		return p, false
	}
	p.kind = b[4]
	copy(p.sender[:], b[5:37])
	copy(p.nonce[:], b[37:53])
	return p, true
}

func verifyProbe(b, key []byte) bool {
	return isProbe(b) && hmac.Equal(b[probeLen-macLen:], probeMAC(key, b[:probeLen-macLen]))
}

// STUN (RFC 5389) binding request and the XOR-MAPPED-ADDRESS of its answer.
const stunCookie = 0x2112A442

func isSTUN(b []byte) bool {
	return len(b) >= 20 && b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:8]) == stunCookie
}

func stunRequest(txid [12]byte) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[0:2], 0x0001)
	binary.BigEndian.PutUint32(b[4:8], stunCookie)
	copy(b[8:20], txid[:])
	return b
}

func parseSTUN(b []byte, txid [12]byte) (netip.AddrPort, bool) {
	if !isSTUN(b) || binary.BigEndian.Uint16(b[0:2]) != 0x0101 || string(b[8:20]) != string(txid[:]) {
		return netip.AddrPort{}, false
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if 20+n > len(b) {
		return netip.AddrPort{}, false
	}
	attrs := b[20 : 20+n]
	for len(attrs) >= 4 {
		t := binary.BigEndian.Uint16(attrs[0:2])
		l := int(binary.BigEndian.Uint16(attrs[2:4]))
		if 4+l > len(attrs) {
			break
		}
		v := attrs[4 : 4+l]
		if t == 0x0020 && l >= 8 && v[1] == 0x01 {
			port := binary.BigEndian.Uint16(v[2:4]) ^ uint16(stunCookie>>16)
			var ip [4]byte
			binary.BigEndian.PutUint32(ip[:], binary.BigEndian.Uint32(v[4:8])^stunCookie)
			return netip.AddrPortFrom(netip.AddrFrom4(ip), port), true
		}
		attrs = attrs[4+((l+3)&^3):]
	}
	return netip.AddrPort{}, false
}
