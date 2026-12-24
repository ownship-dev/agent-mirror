package access

import (
	"context"
	"sync"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

const (
	reportEvery = 60 * time.Second
	// A denial reports sooner, but never more than once every few seconds.
	denialDelay = 5 * time.Second
	maxDenials  = 200
)

type countKey struct {
	endpoint, subject string
	allowed           bool
}

// Reporter counts decisions and sends them as one AccessReport a minute.
type Reporter struct {
	mu      sync.Mutex
	counts  map[countKey]uint32
	denials []*agentv1.AccessDenial
	kick    chan struct{}
	now     func() time.Time
}

func NewReporter() *Reporter {
	return &Reporter{counts: map[countKey]uint32{}, kick: make(chan struct{}, 1), now: time.Now}
}

func (r *Reporter) Record(d Decision) {
	r.mu.Lock()
	r.counts[countKey{d.EndpointID, d.Subject, d.Allowed}]++
	if !d.Allowed && len(r.denials) < maxDenials {
		r.denials = append(r.denials, &agentv1.AccessDenial{EndpointId: d.EndpointID, Subject: d.Subject,
			Path: truncate(d.Path, 512), Ip: d.IP, Reason: d.Reason, AtUnix: r.now().Unix()})
	}
	r.mu.Unlock()
	if !d.Allowed {
		select {
		case r.kick <- struct{}{}:
		default:
		}
	}
}

// Flush returns what was counted since the last flush, or nil when nothing was.
func (r *Reporter) Flush() *agentv1.AccessReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.counts) == 0 {
		return nil
	}
	rep := &agentv1.AccessReport{Denials: r.denials}
	for k, n := range r.counts {
		rep.Counts = append(rep.Counts, &agentv1.AccessCount{EndpointId: k.endpoint, Subject: k.subject, Allowed: k.allowed, Count: n})
	}
	r.counts, r.denials = map[countKey]uint32{}, nil
	return rep
}

// Run sends reports until ctx ends; send must not block for long.
func (r *Reporter) Run(ctx context.Context, send func(*agentv1.AccessReport)) {
	tick := time.NewTicker(reportEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-r.kick:
			select {
			case <-ctx.Done():
				return
			case <-time.After(denialDelay):
			}
		}
		if rep := r.Flush(); rep != nil {
			send(rep)
		}
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
