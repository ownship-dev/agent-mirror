package endpoint

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// Store keeps the last spec applied per key, so an update or removal works without a redeploy
// and after a restart. It holds Cloudflare tokens, so the file is 0600 like the agent's token.
type Store struct {
	path string
	mu   sync.Mutex
	m    map[string]record
}

type record struct {
	Spec   json.RawMessage `json:"spec"`
	Health json.RawMessage `json:"health,omitempty"`
}

func OpenStore(path string) *Store {
	s := &Store{path: path, m: map[string]record{}}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &s.m)
	}
	return s
}

func (s *Store) Get(key string) (*agentv1.EndpointSpec, *agentv1.HealthcheckConfig, bool) {
	s.mu.Lock()
	r, ok := s.m[key]
	s.mu.Unlock()
	if !ok {
		return nil, nil, false
	}
	spec := &agentv1.EndpointSpec{}
	if protojson.Unmarshal(r.Spec, spec) != nil {
		return nil, nil, false
	}
	var health *agentv1.HealthcheckConfig
	if len(r.Health) > 0 {
		health = &agentv1.HealthcheckConfig{}
		if protojson.Unmarshal(r.Health, health) != nil {
			health = nil
		}
	}
	return spec, health, true
}

func (s *Store) Put(key string, spec *agentv1.EndpointSpec, health *agentv1.HealthcheckConfig) error {
	b, err := protojson.Marshal(spec)
	if err != nil {
		return err
	}
	r := record{Spec: b}
	if health != nil {
		if r.Health, err = protojson.Marshal(health); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = r
	return s.save()
}

func (s *Store) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[key]; !ok {
		return nil
	}
	delete(s.m, key)
	return s.save()
}

// save writes a temp file and renames it, so a crash never leaves half a file.
func (s *Store) save() error {
	if s.path == "" {
		return nil
	}
	b, err := json.Marshal(s.m)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".endpoints-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}
