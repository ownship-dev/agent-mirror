package executors

import (
	"bufio"
	"context"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

// vmConsoleSocket is where qemu-server exposes a VM's serial0; tests replace it.
var vmConsoleSocket = func(vmid string) string { return "/var/run/qemu-server/" + vmid + ".serial0" }

const (
	consoleTailLines = 40
	consoleLineMax   = 300
)

var reConsoleEscape = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-_]`)

// consoleTail keeps the last lines a booting VM printed on its serial console, so a first boot
// that never brings up the guest agent can say why. Best effort: a busy socket yields nothing.
type consoleTail struct {
	mu    sync.Mutex
	lines []string
	stop  context.CancelFunc
	done  chan struct{}
}

func tailVMConsole(ctx context.Context, vmid string) *consoleTail {
	ctx, stop := context.WithCancel(ctx)
	t := &consoleTail{stop: stop, done: make(chan struct{})}
	go t.run(ctx, vmConsoleSocket(vmid))
	return t
}

func (t *consoleTail) run(ctx context.Context, path string) {
	defer close(t.done)
	var d net.Dialer
	for {
		conn, err := d.DialContext(ctx, "unix", path)
		if err == nil {
			go func() { <-ctx.Done(); _ = conn.Close() }()
			sc := bufio.NewScanner(conn)
			sc.Buffer(make([]byte, 0, 4096), 64*1024)
			for sc.Scan() {
				t.add(sc.Text())
			}
			_ = conn.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (t *consoleTail) add(raw string) {
	line := cleanConsoleLine(raw)
	if line == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lines = append(t.lines, line)
	if len(t.lines) > consoleTailLines {
		t.lines = t.lines[len(t.lines)-consoleTailLines:]
	}
}

// cleanConsoleLine drops terminal escapes and control bytes, since the guest writes this text.
func cleanConsoleLine(s string) string {
	s = reConsoleEscape.ReplaceAllString(s, "")
	s = strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > consoleLineMax {
		s = s[:consoleLineMax] + "…"
	}
	return s
}

// Close stops reading and returns what was kept.
func (t *consoleTail) Close() []string {
	t.stop()
	<-t.done
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.lines...)
}

type vmLogKey struct{}

// withVMLog lets Ready report a slow first boot into the deploy's log.
func withVMLog(ctx context.Context, logLine LogFunc) context.Context {
	return context.WithValue(ctx, vmLogKey{}, logLine)
}

func vmLogFrom(ctx context.Context) LogFunc {
	if l, ok := ctx.Value(vmLogKey{}).(LogFunc); ok && l != nil {
		return l
	}
	return nil
}
