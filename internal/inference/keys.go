package inference

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
	"google.golang.org/protobuf/proto"
)

var (
	ErrNoKey   = errors.New("invalid inference key")
	ErrModel   = errors.New("this key may not use this model")
	ErrLimit   = errors.New("this key reached its daily token limit")
	ErrTeamCap = errors.New("the team reached its daily token cap")
)

var keyShape = regexp.MustCompile(`^osk_[A-Za-z0-9]{40}$`)

// imageTokens is what an image counts toward limits, as in @ownship/core.
const imageTokens = 1000

// KeySet is the org's keys as the control plane last sent them, kept on disk for offline restarts.
type KeySet struct {
	path  string
	count *Counter
	now   func() time.Time

	mu     sync.RWMutex
	set    *agentv1.InferenceKeys
	byHash map[string]*agentv1.InferenceKey
}

func OpenKeySet(path string, count *Counter) *KeySet {
	k := &KeySet{path: path, count: count, now: time.Now, set: &agentv1.InferenceKeys{}, byHash: map[string]*agentv1.InferenceKey{}}
	if b, err := os.ReadFile(path); err == nil {
		set := &agentv1.InferenceKeys{}
		if proto.Unmarshal(b, set) == nil {
			k.index(set)
		}
	}
	return k
}

func (k *KeySet) index(set *agentv1.InferenceKeys) {
	k.set = set
	k.byHash = make(map[string]*agentv1.InferenceKey, len(set.GetKeys()))
	for _, key := range set.GetKeys() {
		k.byHash[strings.ToLower(key.GetHashHex())] = key
	}
}

// Apply replaces the set; false when it is older than the one held, so a replay changes nothing.
func (k *KeySet) Apply(set *agentv1.InferenceKeys) bool {
	k.mu.Lock()
	if set.GetVersion() < k.set.GetVersion() {
		k.mu.Unlock()
		return false
	}
	k.index(set)
	k.mu.Unlock()
	if b, err := proto.Marshal(set); err == nil && k.path != "" {
		if os.MkdirAll(filepath.Dir(k.path), 0o700) == nil {
			tmp := k.path + ".tmp"
			if os.WriteFile(tmp, b, 0o600) == nil {
				_ = os.Rename(tmp, k.path)
			}
		}
	}
	return true
}

// Check resolves an Authorization value to its key and refuses what the key may not do now.
func (k *KeySet) Check(bearer, served string, now time.Time) (*agentv1.InferenceKey, error) {
	raw := strings.TrimSpace(bearer)
	if len(raw) > 7 && strings.EqualFold(raw[:7], "bearer ") {
		raw = strings.TrimSpace(raw[7:])
	}
	if !keyShape.MatchString(raw) {
		return nil, ErrNoKey
	}
	sum := sha256.Sum256([]byte(raw))
	h := hex.EncodeToString(sum[:])
	k.mu.RLock()
	key, ok := k.byHash[h]
	blocked, dayEnd := k.set.GetOrgBlocked(), k.set.GetDayEndUnix()
	k.mu.RUnlock()
	if !ok || subtle.ConstantTimeCompare([]byte(strings.ToLower(key.GetHashHex())), []byte(h)) != 1 {
		return nil, ErrNoKey
	}
	inDay := dayEnd == 0 || now.Unix() < dayEnd
	if blocked && inDay {
		return key, ErrTeamCap
	}
	if served != "" && !allows(key, served) {
		return key, ErrModel
	}
	if key.GetBlocked() && inDay {
		return key, ErrLimit
	}
	if lim := key.GetDailyTokens(); lim > 0 && k.count != nil && k.count.UsedToday(key.GetId(), now) >= lim {
		return key, ErrLimit
	}
	return key, nil
}

// allows: an empty list is every model; a model grants its adapters too.
func allows(key *agentv1.InferenceKey, served string) bool {
	if len(key.GetModels()) == 0 {
		return true
	}
	base, _, _ := strings.Cut(served, ":")
	for _, m := range key.GetModels() {
		if m == served || m == base {
			return true
		}
	}
	return false
}
