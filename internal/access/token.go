// Package access enforces Access policies on the agent: it verifies Ownship login tokens and
// path rules offline, in front of every exposure of a protected endpoint.
package access

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// Claims are what Access signs into a login token for one endpoint.
type Claims struct {
	Sub   string   `json:"sub"`
	Aud   string   `json:"aud"`
	Org   string   `json:"org"`
	Email string   `json:"email,omitempty"`
	Roles []string `json:"roles,omitempty"`
	MFA   bool     `json:"mfa,omitempty"`
	Sid   string   `json:"sid,omitempty"`
	St    string   `json:"st,omitempty"`
	Iat   int64    `json:"iat"`
	Exp   int64    `json:"exp"`
}

const clockSkew = 60

var errToken = errors.New("invalid token")

// verifyToken checks an EdDSA JWT against the endpoint's keys, audience and org.
func verifyToken(raw string, keys []*agentv1.AccessKey, aud, org string, now time.Time) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Claims{}, errToken
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &header); err != nil || header.Alg != "EdDSA" {
		return Claims{}, errToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, errToken
	}
	var pub ed25519.PublicKey
	for _, k := range keys {
		if k.GetKid() == header.Kid && len(k.GetPublicKey()) == ed25519.PublicKeySize {
			pub = k.GetPublicKey()
		}
	}
	if pub == nil || !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return Claims{}, errToken
	}
	var c Claims
	if err := decodeSegment(parts[1], &c); err != nil {
		return Claims{}, errToken
	}
	t := now.Unix()
	if c.Aud != aud || c.Org != org || c.Sub == "" || c.Exp <= t || c.Iat > t+clockSkew {
		return Claims{}, errToken
	}
	return c, nil
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
