package mesh

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/curve25519"
)

// Key is an X25519 key, as WireGuard uses them.
type Key [32]byte

func (k Key) hex() string    { return hex.EncodeToString(k[:]) }
func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// Public is the key's public half.
func (k Key) Public() Key {
	var pub Key
	out, _ := curve25519.X25519(k[:], curve25519.Basepoint)
	copy(pub[:], out)
	return pub
}

func newPrivateKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return k, err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k, nil
}

// loadOrCreateKey keeps the private key in one 0600 file; it never leaves the machine.
func loadOrCreateKey(path string) (Key, error) {
	var k Key
	if b, err := os.ReadFile(path); err == nil {
		if len(b) != 32 {
			return k, fmt.Errorf("mesh key %s: want 32 bytes, have %d", path, len(b))
		}
		copy(k[:], b)
		return k, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return k, err
	}
	k, err := newPrivateKey()
	if err != nil {
		return k, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return k, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, k[:], 0o600); err != nil {
		return k, err
	}
	return k, os.Rename(tmp, path)
}

// pairKey is shared by exactly two machines: it signs the probes between them.
func pairKey(priv, peer Key) ([]byte, error) {
	shared, err := curve25519.X25519(priv[:], peer[:])
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte("ownship mesh probe v1"))
	h.Write(shared)
	return h.Sum(nil), nil
}

func parseKey(b []byte) (Key, error) {
	var k Key
	if len(b) != 32 {
		return k, fmt.Errorf("public key: want 32 bytes, have %d", len(b))
	}
	copy(k[:], b)
	return k, nil
}
