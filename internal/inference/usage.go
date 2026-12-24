package inference

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

type minuteAcc struct {
	requests, in, out, images, errors uint64
	latencies                         []uint32
}

type countKey struct{ key, workload, served string }

// Counter keeps counts per key and model for the minute report, and each key's tokens today
// for its limit; never any request content.
type Counter struct {
	path string
	now  func() time.Time

	mu     sync.Mutex
	day    string
	used   map[string]uint64
	minute map[countKey]*minuteAcc
}

type savedCounts struct {
	Day  string            `json:"day"`
	Used map[string]uint64 `json:"used"`
}

func OpenCounter(path string) *Counter {
	c := &Counter{path: path, now: time.Now, used: map[string]uint64{}, minute: map[countKey]*minuteAcc{}}
	if b, err := os.ReadFile(path); err == nil {
		var s savedCounts
		if json.Unmarshal(b, &s) == nil && s.Used != nil {
			c.day, c.used = s.Day, s.Used
		}
	}
	return c
}

func utcDay(t time.Time) string { return t.UTC().Format("2006-01-02") }

func (c *Counter) rollLocked(now time.Time) {
	if d := utcDay(now); d != c.day {
		c.day, c.used = d, map[string]uint64{}
	}
}

func (c *Counter) Add(keyID, workloadID, served string, in, out, images uint64, latency time.Duration, failed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rollLocked(c.now())
	c.used[keyID] += in + out + images*imageTokens
	k := countKey{keyID, workloadID, served}
	a, ok := c.minute[k]
	if !ok {
		a = &minuteAcc{}
		c.minute[k] = a
	}
	a.requests++
	a.in += in
	a.out += out
	a.images += images
	if failed {
		a.errors++
	}
	if len(a.latencies) < 2000 {
		a.latencies = append(a.latencies, uint32(min(latency.Milliseconds(), 1<<31)))
	}
}

func (c *Counter) UsedToday(keyID string, now time.Time) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if utcDay(now) != c.day {
		return 0
	}
	return c.used[keyID]
}

// Flush hands over the minute's counts and saves today's totals.
func (c *Counter) Flush(minute time.Time) []*agentv1.UsageCount {
	c.mu.Lock()
	c.rollLocked(minute)
	out := make([]*agentv1.UsageCount, 0, len(c.minute))
	for k, a := range c.minute {
		slices.Sort(a.latencies)
		out = append(out, &agentv1.UsageCount{
			KeyId: k.key, WorkloadId: k.workload, ServedName: k.served,
			Requests: a.requests, TokensIn: a.in, TokensOut: a.out, Images: a.images, Errors: a.errors,
			LatencyP50Ms: pct(a.latencies, 50), LatencyP95Ms: pct(a.latencies, 95),
		})
	}
	c.minute = map[countKey]*minuteAcc{}
	b, _ := json.Marshal(savedCounts{Day: c.day, Used: c.used})
	c.mu.Unlock()
	slices.SortFunc(out, func(a, b *agentv1.UsageCount) int {
		if a.GetKeyId()+a.GetServedName() < b.GetKeyId()+b.GetServedName() {
			return -1
		}
		return 1
	})
	if c.path != "" && os.MkdirAll(filepath.Dir(c.path), 0o700) == nil {
		tmp := c.path + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, c.path)
		}
	}
	return out
}

func pct(sorted []uint32, p int) uint32 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[min(len(sorted)-1, len(sorted)*p/100)]
}
