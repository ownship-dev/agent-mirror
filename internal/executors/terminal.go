package executors

import (
	"context"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"

	"github.com/creack/pty"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// TerminalManager runs PTY sessions by id, outside the durable path: keystrokes must not replay.
type TerminalManager struct {
	orch Orchestrator
	emit atomic.Value

	mu       sync.Mutex
	sessions map[string]*ptySession
}

type ptySession struct {
	// ptmx is nil for an SSH tunnel, which has no terminal to resize.
	ptmx   *os.File
	w      io.WriteCloser
	cancel context.CancelFunc
	// Input frames in arrival order; one goroutine applies them so keystrokes never reorder.
	in   chan *agentv1.TerminalInput
	done chan struct{}
}

// Pending input frames per session before the receive loop blocks.
const terminalInputBuffer = 256

func NewTerminalManager(orch Orchestrator) *TerminalManager {
	m := &TerminalManager{orch: orch, sessions: map[string]*ptySession{}}
	m.emit.Store(Emit(func(*agentv1.Event) error { return nil }))
	return m
}

// SetEmit points sessions at the current stream on each connect.
func (m *TerminalManager) SetEmit(emit Emit) {
	m.emit.Store(emit)
}

// Handle runs in wire order. Only open spawns a goroutine; other frames go to the session's
// ordered channel.
func (m *TerminalManager) Handle(ctx context.Context, in *agentv1.TerminalInput) {
	if in.GetOpen() {
		go m.open(ctx, in)
		return
	}
	m.mu.Lock()
	s := m.sessions[in.GetSessionId()]
	m.mu.Unlock()
	if s == nil {
		return
	}
	select {
	case s.in <- in:
	case <-s.done:
	case <-ctx.Done():
	}
}

// shellBootstrap opens the best interactive shell the image has, with a prompt that shows where
// you are (user@host:~/dir, # for root, $ otherwise) instead of a bare "#". Constant, so nothing user-given is parsed.
const shellBootstrap = `export TERM=xterm-256color COLORTERM=truecolor
export LANG="${LANG:-C.UTF-8}" HOME="${HOME:-/root}"
p='\[\033[1;32m\]\u@\h\[\033[0m\]:\[\033[1;34m\]\w\[\033[0m\]\$ '
if command -v bash >/dev/null 2>&1; then export PS1="$p"; exec bash -i; fi
case "$(readlink -f /bin/sh 2>/dev/null)" in
*busybox*) export PS1='\u@\h:\w\$ ' ;;
*) if [ "$(id -u 2>/dev/null)" = 0 ]; then s='#'; else s='$'; fi
  u="$(id -un 2>/dev/null || echo "$USER")"; h="$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null)"
  export PS1="$u@${h%%.*}:\${PWD}$s " ;;
esac
exec sh -i`

var interactiveShell = []string{"sh", "-c", shellBootstrap}

func (m *TerminalManager) open(ctx context.Context, in *agentv1.TerminalInput) {
	m.close(in.GetSessionId()) // replace any stale session

	argv, err := m.argv(ctx, in)
	if err != nil {
		m.emitOutput(in.GetSessionId(), []byte("failed to open shell: "+err.Error()+"\r\n"), true)
		return
	}
	if in.GetTunnel() != nil {
		m.openTunnel(in.GetSessionId(), argv)
		return
	}
	sessionCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(sessionCtx, argv[0], argv[1:]...)
	ptmx, err := pty.Start(cmd)
	if err != nil {
		cancel()
		m.emitOutput(in.GetSessionId(), []byte("pty error: "+err.Error()+"\r\n"), true)
		return
	}
	resize(ptmx, in)

	s := &ptySession{
		ptmx:   ptmx,
		w:      ptmx,
		cancel: cancel,
		in:     make(chan *agentv1.TerminalInput, terminalInputBuffer),
		done:   make(chan struct{}),
	}
	m.mu.Lock()
	m.sessions[in.GetSessionId()] = s
	m.mu.Unlock()

	go m.drain(in.GetSessionId(), s)
	go m.pump(in.GetSessionId(), ptmx)
}

// argv resolves what a session runs: a shell or console in a workload, the machine's own shell,
// or sshd for a tunnel. Credentials come from the container's own env, never argv or the wire.
func (m *TerminalManager) argv(ctx context.Context, in *agentv1.TerminalInput) ([]string, error) {
	target := in.GetTarget()
	if t := in.GetTunnel(); t != nil {
		if target == agentv1.TerminalTarget_TERMINAL_TARGET_HOST {
			u, err := hostShellUser()
			if err != nil {
				return nil, err
			}
			return sshdArgv(in.GetSessionId(), t, u)
		}
		inner, err := sshdArgv(in.GetSessionId(), t, "")
		if err != nil {
			return nil, err
		}
		return m.orch.LxcExecArgs(ctx, in.GetProjectId(), inner, false)
	}
	if target == agentv1.TerminalTarget_TERMINAL_TARGET_HOST {
		return hostShellArgv()
	}
	workload := in.GetProjectId()
	inner := interactiveShell
	lxc := target == agentv1.TerminalTarget_TERMINAL_TARGET_LXC
	if ex := in.GetExec(); ex != nil && ex.GetServiceId() != "" && len(ex.GetArgv()) > 0 {
		workload = ex.GetServiceId()
		inner = ex.GetArgv()
		lxc = false
		for _, kv := range ex.GetEnv() {
			// Prefixed via `env`, never as argv secrets.
			inner = append([]string{"env", kv.GetKey() + "=" + kv.GetValue()}, inner...)
		}
	}
	if lxc {
		return m.orch.LxcExecArgs(ctx, workload, inner, true)
	}
	return m.orch.ExecArgs(ctx, workload, inner, true)
}

// openTunnel pipes raw SSH bytes between the stream and sshd; there is no PTY.
func (m *TerminalManager) openTunnel(sessionID string, argv []string) {
	sessionCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(sessionCtx, argv[0], argv[1:]...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		m.emitOutput(sessionID, nil, true)
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		cancel()
		m.emitOutput(sessionID, nil, true)
		return
	}
	s := &ptySession{w: stdin, cancel: cancel, in: make(chan *agentv1.TerminalInput, terminalInputBuffer), done: make(chan struct{})}
	m.mu.Lock()
	m.sessions[sessionID] = s
	m.mu.Unlock()
	go m.drain(sessionID, s)
	go func() {
		m.pump(sessionID, stdout)
		_ = cmd.Wait()
	}()
}

// drain applies a session's input frames one at a time, in order.
func (m *TerminalManager) drain(sessionID string, s *ptySession) {
	for {
		select {
		case <-s.done:
			return
		case in := <-s.in:
			if in.GetClose() {
				m.close(sessionID)
				return
			}
			if s.ptmx != nil {
				resize(s.ptmx, in)
			}
			if len(in.GetData()) > 0 {
				_, _ = s.w.Write(in.GetData())
			}
		}
	}
}

// maxPTYDim matches the control plane's cap; the uint32 to uint16 narrowing would wrap,
// so the wire value is not trusted.
const maxPTYDim = 1000

// ptyDimsOK is separate so the bounds are testable without a PTY.
func ptyDimsOK(in *agentv1.TerminalInput) bool {
	rows, cols := in.GetRows(), in.GetCols()
	return rows > 0 && cols > 0 && rows <= maxPTYDim && cols <= maxPTYDim
}

// resize ignores out-of-range dimensions.
func resize(ptmx *os.File, in *agentv1.TerminalInput) {
	if !ptyDimsOK(in) {
		return
	}
	_ = pty.Setsize(ptmx, &pty.Winsize{Rows: uint16(in.GetRows()), Cols: uint16(in.GetCols())})
}

func (m *TerminalManager) pump(sessionID string, r io.Reader) {
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			// emit copies synchronously, so buf can be reused.
			m.emitOutput(sessionID, buf[:n], false)
		}
		if err != nil {
			break
		}
	}
	m.emitOutput(sessionID, nil, true)
	m.close(sessionID)
}

func (m *TerminalManager) close(sessionID string) {
	m.mu.Lock()
	s := m.sessions[sessionID]
	delete(m.sessions, sessionID)
	m.mu.Unlock()
	if s != nil {
		close(s.done) // stops drain and unblocks Handle
		s.cancel()
		_ = s.w.Close()
	}
}

func (m *TerminalManager) emitOutput(sessionID string, data []byte, closed bool) {
	emit := m.emit.Load().(Emit)
	_ = emit(&agentv1.Event{
		Payload: &agentv1.Event_TerminalOutput{
			TerminalOutput: &agentv1.TerminalOutput{SessionId: sessionID, Data: data, Closed: closed},
		},
	})
}
