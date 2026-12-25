package client

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/ownship/agent/internal/backup"
	"github.com/ownship/agent/internal/edge"
	"github.com/ownship/agent/internal/fleet"
	"github.com/ownship/agent/internal/mesh"
	"github.com/ownship/agent/internal/router"
)

// The gateway keeps only capabilities on @ownship/core's allowlist (copied in testdata/core), so
// one missing there is dropped silently and its feature stays hidden.
func TestAnnouncedCapabilitiesAreAllowlisted(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/core/agent-capabilities.ts")
	if err != nil {
		t.Fatal(err)
	}
	var allowed []string
	for _, list := range regexp.MustCompile(`CAPABILITIES = \[([^\]]*)\]`).FindAllStringSubmatch(string(raw), -1) {
		for _, q := range regexp.MustCompile(`'([a-z0-9_]+)'`).FindAllStringSubmatch(list[1], -1) {
			allowed = append(allowed, q[1])
		}
	}
	announced := append(slices.Clone(router.Capabilities),
		VMImageFetchCapability, VMImagePrefetchCapability, GuestConvertCapability, GuestVMCapability, fleet.Capability, backup.CapabilityPBS, mesh.Capability, edge.Capability)
	if len(allowed) < 5 {
		t.Fatalf("allowlist parsed to %v", allowed)
	}
	for _, c := range announced {
		if !slices.Contains(allowed, c) {
			t.Errorf("capability %q is not in @ownship/core's AGENT_CAPABILITIES; add it there first", c)
		}
	}
}
