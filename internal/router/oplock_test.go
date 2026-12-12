package router

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/ownship/agent/internal/executors"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// blockingExec records when each Deploy runs and holds it until released, so overlap is visible.
type blockingExec struct {
	executors.Executor
	mu       sync.Mutex
	running  map[string]int
	overlap  bool
	started  chan string
	release  chan struct{}
	toPhase  agentv1.Phase
	finished chan string
}

func newBlockingExec() *blockingExec {
	return &blockingExec{
		running:  map[string]int{},
		started:  make(chan string, 8),
		release:  make(chan struct{}),
		finished: make(chan string, 8),
	}
}

func (b *blockingExec) Deploy(ctx context.Context, cmd *agentv1.Deploy, emit executors.Emit) error {
	key := cmd.GetProjectId()
	b.mu.Lock()
	b.running[key]++
	if b.running[key] > 1 {
		b.overlap = true
	}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.running[key]--
		b.mu.Unlock()
		b.finished <- cmd.GetDeploymentId()
	}()
	if b.toPhase != agentv1.Phase_PHASE_UNSPECIFIED {
		_ = emit(&agentv1.Event{Payload: &agentv1.Event_Lifecycle{Lifecycle: &agentv1.Lifecycle{
			DeploymentId: cmd.GetDeploymentId(), Phase: b.toPhase,
		}}})
	}
	b.started <- cmd.GetDeploymentId()
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type events struct {
	mu  sync.Mutex
	all []*agentv1.Event
}

func (e *events) emit(ev *agentv1.Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.all = append(e.all, ev)
	return nil
}

func (e *events) failures() map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]string{}
	for _, ev := range e.all {
		if f := ev.GetError(); f != nil {
			out[f.GetDeploymentId()] = f.GetCode()
		}
	}
	return out
}

func (e *events) logs(deploymentID string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, ev := range e.all {
		if l := ev.GetLog(); l != nil && l.GetDeploymentId() == deploymentID {
			out = append(out, l.GetData())
		}
	}
	return out
}

func deployCmd(id, project string) *agentv1.Command {
	return &agentv1.Command{Id: "cmd-" + id, Payload: &agentv1.Command_Deploy{Deploy: &agentv1.Deploy{DeploymentId: id, ProjectId: project}}}
}

func cancelCmd(id string) *agentv1.Command {
	return &agentv1.Command{Id: "cancel-" + id, Payload: &agentv1.Command_CancelDeploy{CancelDeploy: &agentv1.CancelDeploy{DeploymentId: id}}}
}

func newTestRouter(exec executors.Executor) *Router {
	return New(exec, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func waitFor(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out")
		return ""
	}
}

func TestOpLockSerializesSameWorkload(t *testing.T) {
	exec := newBlockingExec()
	r := newTestRouter(exec)
	ev := &events{}
	go r.Handle(context.Background(), deployCmd("d1", "p1"), ev.emit)
	if got := waitFor(t, exec.started); got != "d1" {
		t.Fatalf("started %s", got)
	}
	go r.Handle(context.Background(), deployCmd("d2", "p1"), ev.emit)
	select {
	case id := <-exec.started:
		t.Fatalf("%s started while d1 still held the workload", id)
	case <-time.After(150 * time.Millisecond):
	}
	if logs := ev.logs("d2"); len(logs) == 0 || logs[0] != "waiting for the previous operation on this app" {
		t.Fatalf("waiting deploy logged %q", logs)
	}
	exec.release <- struct{}{}
	if got := waitFor(t, exec.started); got != "d2" {
		t.Fatalf("started %s", got)
	}
	exec.release <- struct{}{}
	if exec.overlap {
		t.Fatal("two deploys of one workload overlapped")
	}
}

func TestOpLockParallelDifferentWorkloads(t *testing.T) {
	exec := newBlockingExec()
	r := newTestRouter(exec)
	ev := &events{}
	go r.Handle(context.Background(), deployCmd("d1", "p1"), ev.emit)
	go r.Handle(context.Background(), deployCmd("d2", "p2"), ev.emit)
	waitFor(t, exec.started)
	waitFor(t, exec.started)
	exec.release <- struct{}{}
	exec.release <- struct{}{}
}

func TestCancelBeforeStartingReportsCancelled(t *testing.T) {
	exec := newBlockingExec()
	exec.toPhase = agentv1.Phase_PHASE_BUILDING
	r := newTestRouter(exec)
	ev := &events{}
	go r.Handle(context.Background(), deployCmd("d1", "p1"), ev.emit)
	waitFor(t, exec.started)
	r.Handle(context.Background(), cancelCmd("d1"), ev.emit)
	waitFor(t, exec.finished)
	time.Sleep(20 * time.Millisecond)
	if code := ev.failures()["d1"]; code != "CANCELLED" {
		t.Fatalf("cancelled deploy reported %q", code)
	}
}

func TestCancelWhileWaitingForTheLock(t *testing.T) {
	exec := newBlockingExec()
	r := newTestRouter(exec)
	ev := &events{}
	go r.Handle(context.Background(), deployCmd("d1", "p1"), ev.emit)
	waitFor(t, exec.started)
	done := make(chan struct{})
	go func() {
		r.Handle(context.Background(), deployCmd("d2", "p1"), ev.emit)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	r.Handle(context.Background(), cancelCmd("d2"), ev.emit)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled waiting deploy kept waiting")
	}
	if code := ev.failures()["d2"]; code != "CANCELLED" {
		t.Fatalf("got %q", code)
	}
	exec.release <- struct{}{}
}

func TestCancelAfterStartingIgnored(t *testing.T) {
	exec := newBlockingExec()
	exec.toPhase = agentv1.Phase_PHASE_STARTING
	r := newTestRouter(exec)
	ev := &events{}
	go r.Handle(context.Background(), deployCmd("d1", "p1"), ev.emit)
	waitFor(t, exec.started)
	r.Handle(context.Background(), cancelCmd("d1"), ev.emit)
	exec.release <- struct{}{}
	waitFor(t, exec.finished)
	time.Sleep(20 * time.Millisecond)
	if code, failed := ev.failures()["d1"]; failed {
		t.Fatalf("a deploy past starting was cancelled (%s)", code)
	}
}

func TestTimeoutStartsAfterLock(t *testing.T) {
	old := commandTimeout
	commandTimeout = 300 * time.Millisecond
	defer func() { commandTimeout = old }()
	exec := newBlockingExec()
	r := newTestRouter(exec)
	ev := &events{}
	go r.Handle(context.Background(), deployCmd("d1", "p1"), ev.emit)
	waitFor(t, exec.started)
	go r.Handle(context.Background(), deployCmd("d2", "p1"), ev.emit)
	// d1 holds the lock for most of d2's timeout; d2 must still get its own full window.
	time.Sleep(250 * time.Millisecond)
	exec.release <- struct{}{}
	waitFor(t, exec.finished)
	if got := waitFor(t, exec.started); got != "d2" {
		t.Fatalf("started %s", got)
	}
	exec.release <- struct{}{}
	waitFor(t, exec.finished)
	if _, failed := ev.failures()["d2"]; failed {
		t.Fatal("d2 timed out while it only waited for the lock")
	}
}

// A cancel and the move to PHASE_STARTING race; exactly one of them may win.
func TestCancelAfterStartIsANoOp(t *testing.T) {
	var c cancels
	ctx, cancel := context.WithCancelCause(context.Background())
	c.add("d1", cancel)
	var seen []agentv1.Phase
	emit := c.stopsBeingCancellable("d1", func(e *agentv1.Event) error {
		seen = append(seen, e.GetLifecycle().GetPhase())
		return nil
	})
	if err := emit(lifecycleEvent("d1", agentv1.Phase_PHASE_STARTING)); err != nil {
		t.Fatal(err)
	}
	if c.cancel("d1", false) {
		t.Fatal("a started deploy must not be cancellable")
	}
	if ctx.Err() != nil {
		t.Fatal("the started deploy's context was cancelled")
	}
	if len(seen) != 1 {
		t.Fatalf("seen = %v", seen)
	}
}

func TestForceCancelStopsAStartedDeploy(t *testing.T) {
	var c cancels
	ctx, cancel := context.WithCancelCause(context.Background())
	c.add("d1", cancel)
	emit := c.stopsBeingCancellable("d1", func(*agentv1.Event) error { return nil })
	if err := emit(lifecycleEvent("d1", agentv1.Phase_PHASE_STARTING)); err != nil {
		t.Fatal(err)
	}
	if !c.cancel("d1", true) {
		t.Fatal("a forced cancel must reach a started deploy")
	}
	if !errors.Is(context.Cause(ctx), errCancelRequested) {
		t.Fatal("context not cancelled")
	}
	c.drop("d1")
	if len(c.started) != 0 || len(c.m) != 0 {
		t.Fatalf("left behind: %v %v", c.started, c.m)
	}
}

func TestStartingAfterCancelIsRefusedAndNeverReported(t *testing.T) {
	var c cancels
	ctx, cancel := context.WithCancelCause(context.Background())
	c.add("d1", cancel)
	var seen int
	emit := c.stopsBeingCancellable("d1", func(*agentv1.Event) error { seen++; return nil })
	if !c.cancel("d1", false) {
		t.Fatal("cancel before starting must succeed")
	}
	err := emit(lifecycleEvent("d1", agentv1.Phase_PHASE_STARTING))
	if !errors.Is(err, errCancelRequested) {
		t.Fatalf("err = %v, want the cancel so the deployer stops before touching the workload", err)
	}
	if seen != 0 {
		t.Fatal("STARTING must not be reported for a cancelled deploy")
	}
	if !errors.Is(context.Cause(ctx), errCancelRequested) {
		t.Fatal("context not cancelled")
	}
}

func lifecycleEvent(id string, phase agentv1.Phase) *agentv1.Event {
	return &agentv1.Event{Payload: &agentv1.Event_Lifecycle{Lifecycle: &agentv1.Lifecycle{DeploymentId: id, Phase: phase}}}
}

// A managed database's deploy must queue behind its own backup or restore.
func TestServiceDeployLocksOnTheService(t *testing.T) {
	deploy := &agentv1.Command{Payload: &agentv1.Command_Deploy{Deploy: &agentv1.Deploy{ServiceId: "svc-1"}}}
	backup := &agentv1.Command{Payload: &agentv1.Command_Backup{Backup: &agentv1.Backup{WorkloadId: "svc-1"}}}
	if workloadKey(deploy) == "" || workloadKey(deploy) != workloadKey(backup) {
		t.Fatalf("deploy key %q, backup key %q", workloadKey(deploy), workloadKey(backup))
	}
}

func TestCancelThatArrivesBeforeItsDeployRefusesIt(t *testing.T) {
	exec := newBlockingExec()
	r := newTestRouter(exec)
	ev := &events{}
	r.Handle(context.Background(), cancelCmd("d1"), ev.emit)
	done := make(chan struct{})
	go func() {
		r.Handle(context.Background(), deployCmd("d1", "p1"), ev.emit)
		close(done)
	}()
	select {
	case <-done:
	case <-exec.started:
		t.Fatal("a deploy cancelled before it arrived was started")
	case <-time.After(5 * time.Second):
		t.Fatal("the deploy never ended")
	}
	if code := ev.failures()["d1"]; code != "CANCELLED" {
		t.Fatalf("got %q", code)
	}
}

func TestEarlyCancelsAreForgottenAfterAWhile(t *testing.T) {
	var c cancels
	c.cancel("d1", false)
	c.early["d1"] = time.Now().Add(-earlyCancelTTL - time.Second)
	c.cancel("d2", false)
	if _, ok := c.early["d1"]; ok {
		t.Fatal("an expired early cancel was kept")
	}
	_, cancel := context.WithCancelCause(context.Background())
	if c.add("d2", cancel) {
		t.Fatal("d2 was cancelled before it arrived")
	}
}
