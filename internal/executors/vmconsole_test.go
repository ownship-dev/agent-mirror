package executors

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func TestCleanConsoleLineStripsEscapesAndControlBytes(t *testing.T) {
	got := cleanConsoleLine("\x1b[0;32m  OK  \x1b[0m] Started \x07cloud-init\r")
	if got != "OK  ] Started cloud-init" {
		t.Fatalf("%q", got)
	}
	if l := cleanConsoleLine(strings.Repeat("x", 400)); len(l) > consoleLineMax+len("…") {
		t.Fatalf("not capped: %d", len(l))
	}
}

func fakeConsole(t *testing.T, text string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "serial0")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte(text))
	}()
	orig := vmConsoleSocket
	vmConsoleSocket = func(string) string { return sock }
	t.Cleanup(func() { vmConsoleSocket = orig })
}

func TestVMReadyReportsTheConsoleWhenTheGuestAgentNeverAnswers(t *testing.T) {
	fastVMWaits(t)
	_, g := testVMGuest(t)
	fakeConsole(t, "Booting\ncloud-init: Temporary failure resolving 'archive.ubuntu.com'\n")
	vmQM(t, "", func(args []string) ([]byte, error, bool) {
		if args[0] == "agent" {
			return []byte("QEMU guest agent is not running"), errors.New("exit 255"), true
		}
		return nil, nil, false
	})
	var mu sync.Mutex
	var lines []string
	logLine := func(_ agentv1.LogStream, s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() }
	err := g.Ready(withVMLog(context.Background(), logLine), "201")
	if err == nil || !strings.Contains(err.Error(), "qemu-guest-agent") {
		t.Fatalf("err %v", err)
	}
	all := strings.Join(lines, "\n")
	for _, want := range []string{"waiting for the guest agent in VM 201", "last lines of VM 201's console", "Temporary failure resolving"} {
		if !strings.Contains(all, want) {
			t.Errorf("log misses %q:\n%s", want, all)
		}
	}
}
