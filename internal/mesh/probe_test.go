package mesh

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func pair(t *testing.T) (a, b Key, ka, kb []byte) {
	t.Helper()
	a, _ = newPrivateKey()
	b, _ = newPrivateKey()
	ka, err := pairKey(a, b.Public())
	if err != nil {
		t.Fatal(err)
	}
	kb, _ = pairKey(b, a.Public())
	return a, b, ka, kb
}

func TestBothSidesDeriveTheSamePairKey(t *testing.T) {
	_, _, ka, kb := pair(t)
	if string(ka) != string(kb) {
		t.Fatal("pair keys differ")
	}
}

func TestProbeVerifiesOnlyWithThePairKey(t *testing.T) {
	a, _, ka, kb := pair(t)
	p := probe{kind: probePing, sender: a.Public(), nonce: [16]byte{1, 2, 3}}
	raw := p.marshal(ka)
	if !verifyProbe(raw, kb) {
		t.Fatal("the peer must accept it")
	}
	got, ok := parseProbe(raw)
	if !ok || got.kind != probePing || got.sender != a.Public() || got.nonce != p.nonce {
		t.Fatalf("parsed %+v", got)
	}
	_, _, other, _ := pair(t)
	if verifyProbe(raw, other) {
		t.Fatal("a third machine's key must not verify it")
	}
	raw[40] ^= 1
	if verifyProbe(raw, kb) {
		t.Fatal("a changed nonce must not verify")
	}
}

func TestProbeNeverLooksLikeWireGuard(t *testing.T) {
	if b := probeMagic[0]; b >= 1 && b <= 4 {
		t.Fatalf("probe magic starts with %d", b)
	}
	if isProbe([]byte{1, 0, 0, 0}) {
		t.Fatal("a handshake is not a probe")
	}
}

func TestSTUNAnswerGivesTheMappedAddress(t *testing.T) {
	txid := [12]byte{9, 9, 9}
	req := stunRequest(txid)
	if !isSTUN(req) {
		t.Fatal("request must look like STUN")
	}
	want := netip.MustParseAddrPort("203.0.113.7:51820")
	resp := make([]byte, 20+12)
	binary.BigEndian.PutUint16(resp[0:2], 0x0101)
	binary.BigEndian.PutUint16(resp[2:4], 12)
	binary.BigEndian.PutUint32(resp[4:8], stunCookie)
	copy(resp[8:20], txid[:])
	binary.BigEndian.PutUint16(resp[20:22], 0x0020)
	binary.BigEndian.PutUint16(resp[22:24], 8)
	resp[25] = 0x01
	binary.BigEndian.PutUint16(resp[26:28], want.Port()^uint16(stunCookie>>16))
	ip := want.Addr().As4()
	binary.BigEndian.PutUint32(resp[28:32], binary.BigEndian.Uint32(ip[:])^stunCookie)
	got, ok := parseSTUN(resp, txid)
	if !ok || got != want {
		t.Fatalf("got %v %v", got, ok)
	}
	if _, ok := parseSTUN(resp, [12]byte{1}); ok {
		t.Fatal("an answer to another request must be ignored")
	}
}
