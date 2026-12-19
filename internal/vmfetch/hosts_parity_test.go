package vmfetch

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

func TestHostsMatchCore(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/core/vm-images.ts")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`VM_IMAGE_HOSTS = \[([^\]]*)\]`).FindStringSubmatch(string(raw))
	if block == nil {
		t.Fatal("VM_IMAGE_HOSTS not found in testdata/core/vm-images.ts")
	}
	var core []string
	for _, q := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(block[1], -1) {
		core = append(core, q[1])
	}
	if !slices.Equal(Hosts, core) {
		t.Errorf("Hosts = %v, @ownship/core VM_IMAGE_HOSTS = %v", Hosts, core)
	}
}
