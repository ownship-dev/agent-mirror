package executors

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// fakePctConfig serves CONFIG for `pct config` and records every call, one per line.
func fakePctConfig(t *testing.T, config string) func() []string {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\necho \"$*\" >> \"$FAKE_PCT_LOG\"\n[ \"$1\" = config ] && printf '%s' \"$FAKE_PCT_CONFIG\"\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "pct"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(bin, "calls")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_PCT_LOG", log)
	t.Setenv("FAKE_PCT_CONFIG", config)
	return func() []string {
		data, _ := os.ReadFile(log)
		return strings.Split(strings.TrimSpace(string(data)), "\n")
	}
}

func TestLXCSetNetworkKeepsTheMAC(t *testing.T) {
	calls := fakePctConfig(t, "arch: amd64\nnet0: name=eth0,bridge=vmbr0,hwaddr=BC:24:11:AA:BB:CC,ip=dhcp,type=veth\n")
	err := lxcGuest{}.SetNetwork(context.Background(), "142", netSpec{Bridge: "vmbr0",
		Network: &agentv1.NetworkConfig{Mode: "dhcp", Bridge: "vmbr1"}})
	if err != nil {
		t.Fatal(err)
	}
	want := "set 142 --net0 name=eth0,bridge=vmbr1,hwaddr=BC:24:11:AA:BB:CC,ip=dhcp --delete nameserver"
	if got := calls(); got[len(got)-1] != want {
		t.Fatalf("calls %q, want last %q", got, want)
	}
}

func TestLXCSetNetworkWithoutAReadableMACLetsProxmoxPick(t *testing.T) {
	calls := fakePctConfig(t, "net0: name=eth0,bridge=vmbr0,hwaddr=nope,ip=dhcp\n")
	if err := (lxcGuest{}).SetNetwork(context.Background(), "142", netSpec{Bridge: "vmbr0"}); err != nil {
		t.Fatal(err)
	}
	want := "set 142 --net0 name=eth0,bridge=vmbr0,ip=dhcp --delete nameserver"
	if got := calls(); got[len(got)-1] != want {
		t.Fatalf("calls %q, want last %q", got, want)
	}
}
