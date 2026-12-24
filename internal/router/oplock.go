package router

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ownship/agent/internal/executors"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// waitNoticeEvery paces the "still waiting" line, which also keeps the control plane's stall
// sweep from failing a deploy that is only queued behind another operation.
var waitNoticeEvery = time.Minute

const waitingNotice = "waiting for the previous operation on this app"

// errCancelRequested is the cause a CancelDeploy puts on a deploy's context.
var errCancelRequested = errors.New("Cancelled")

const codeCancelled = "CANCELLED"

// opLocks serializes every operation on one workload, separately from the orchestrators' own locks.
type opLocks struct {
	mu   sync.Mutex
	held map[string]chan struct{}
}

// acquire blocks until key is free or ctx ends. onWait runs once on the first wait, then once
// per waitNoticeEvery.
func (l *opLocks) acquire(ctx context.Context, key string, onWait func()) (func(), error) {
	var ticker *time.Ticker
	defer func() {
		if ticker != nil {
			ticker.Stop()
		}
	}()
	for {
		l.mu.Lock()
		if l.held == nil {
			l.held = map[string]chan struct{}{}
		}
		busy, taken := l.held[key]
		if !taken {
			done := make(chan struct{})
			l.held[key] = done
			l.mu.Unlock()
			return func() {
				l.mu.Lock()
				delete(l.held, key)
				l.mu.Unlock()
				close(done)
			}, nil
		}
		l.mu.Unlock()
		var tick <-chan time.Time
		if ticker == nil {
			if onWait != nil {
				onWait()
			}
			ticker = time.NewTicker(waitNoticeEvery)
		}
		tick = ticker.C
		select {
		case <-busy:
		case <-tick:
			if onWait != nil {
				onWait()
			}
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
}

// workloadKey names the workload a command acts on; "" means the command takes no lock.
func workloadKey(cmd *agentv1.Command) string {
	switch p := cmd.GetPayload().(type) {
	case *agentv1.Command_Deploy:
		// The deployer's own workload order, so a deploy shares its lock with that workload's backups.
		d := p.Deploy
		for _, id := range []string{d.GetReplicaId(), d.GetServiceId(), d.GetPreviewId(), d.GetProjectId()} {
			if id != "" {
				return id
			}
		}
	case *agentv1.Command_Destroy:
		d := p.Destroy
		for _, id := range []string{d.GetPreviewId(), d.GetServiceId(), d.GetProjectId()} {
			if id != "" {
				return id
			}
		}
	case *agentv1.Command_Sleep:
		return p.Sleep.GetProjectId()
	case *agentv1.Command_Wake:
		return p.Wake.GetProjectId()
	case *agentv1.Command_NetworkUpdate:
		return p.NetworkUpdate.GetWorkloadId()
	case *agentv1.Command_Backup:
		return p.Backup.GetWorkloadId()
	case *agentv1.Command_RestoreBackup:
		return p.RestoreBackup.GetWorkloadId()
	case *agentv1.Command_BackupJob:
		return backupWorkload(p.BackupJob)
	case *agentv1.Command_ModelRun:
		return p.ModelRun.GetWorkloadId()
	case *agentv1.Command_ModelStop:
		return p.ModelStop.GetWorkloadId()
	}
	return ""
}

// earlyCancelTTL is how long a cancel for a deploy not yet seen is kept for that deploy.
const earlyCancelTTL = 15 * time.Minute

// cancels holds each deploy's cancel: in m before PHASE_STARTING, where any cancel stops it, and
// in started after, where only a forced one does.
type cancels struct {
	mu      sync.Mutex
	m       map[string]context.CancelCauseFunc
	started map[string]context.CancelCauseFunc
	early   map[string]time.Time
}

// add registers a deploy's cancel; false means a cancel for it already arrived.
func (c *cancels) add(id string, fn context.CancelCauseFunc) bool {
	if id == "" {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.early[id]; ok {
		delete(c.early, id)
		return false
	}
	if c.m == nil {
		c.m = map[string]context.CancelCauseFunc{}
	}
	c.m[id] = fn
	return true
}

func (c *cancels) busy() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)+len(c.started) > 0
}

func (c *cancels) drop(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, id)
	delete(c.started, id)
}

// cancel and start share c.mu, so a plain cancel either stops a deploy or finds it started.
func (c *cancels) cancel(id string, force bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	fn, ok := c.m[id]
	delete(c.m, id)
	if !ok && force {
		fn, ok = c.started[id]
		delete(c.started, id)
	}
	if ok {
		fn(errCancelRequested)
		return true
	}
	c.remember(id)
	return false
}

// remember keeps a cancel whose deploy has not arrived, since the two can cross on the way.
func (c *cancels) remember(id string) {
	if id == "" {
		return
	}
	now := time.Now()
	for k, at := range c.early {
		if now.Sub(at) > earlyCancelTTL {
			delete(c.early, k)
		}
	}
	if c.early == nil {
		c.early = map[string]time.Time{}
	}
	c.early[id] = now
}

// start takes the deploy out of reach of a plain cancel; false means a cancel got there first.
func (c *cancels) start(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	fn, ok := c.m[id]
	delete(c.m, id)
	if ok {
		if c.started == nil {
			c.started = map[string]context.CancelCauseFunc{}
		}
		c.started[id] = fn
	}
	return ok
}

// stopsBeingCancellable wraps a deploy's emit: once it reports PHASE_STARTING it can't be stopped.
// A cancel that won the race fails that emit, so the deployer stops before touching the workload.
func (c *cancels) stopsBeingCancellable(id string, emit executors.Emit) executors.Emit {
	var started atomic.Bool
	return func(e *agentv1.Event) error {
		if l := e.GetLifecycle(); l != nil && l.GetDeploymentId() == id && l.GetPhase() >= agentv1.Phase_PHASE_STARTING &&
			l.GetPhase() != agentv1.Phase_PHASE_FAILED && !started.Load() {
			if !c.start(id) {
				return errCancelRequested
			}
			started.Store(true)
		}
		return emit(e)
	}
}

func waitingLog(deploymentID string) *agentv1.Event {
	return &agentv1.Event{Payload: &agentv1.Event_Log{Log: &agentv1.LogChunk{
		DeploymentId: deploymentID,
		Stream:       agentv1.LogStream_LOG_STREAM_SYSTEM,
		Data:         waitingNotice,
		Ts:           time.Now().UnixMilli(),
	}}}
}

func cancelledError() error {
	return &executors.CodedError{Code: codeCancelled, Err: errCancelRequested}
}
