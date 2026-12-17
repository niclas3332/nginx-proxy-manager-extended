package uptime

import (
	"fmt"
	"sync"
	"time"
)

const (
	trackerMinutes = 60
	minuteMS       = int64(60000)
)

type bucket struct {
	minute           int64 // unix minute the counts belong to
	requests, errors int
	samples          int // requests with an upstream time
	msSum            int64
}

// Tracker counts upstream requests and upstream errors per host in one-minute buckets of the last 60 minutes. The
// analytics pipeline feeds it on its single worker, so ObserveUpstream only takes a short mutex and allocates only
// for the first request of a host.
type Tracker struct {
	now func() time.Time

	mu    sync.Mutex
	hosts map[string]*[trackerMinutes]bucket
	known map[string]bool // nil until the first SetHosts: every host is counted
}

func NewTracker(now func() time.Time) *Tracker {
	if now == nil {
		now = time.Now
	}
	return &Tracker{now: now, hosts: map[string]*[trackerMinutes]bucket{}}
}

// ObserveUpstream counts one request of hostID that reached (or tried to reach) its upstream. ts is unix ms;
// lines older than 60 minutes or more than one minute in the future are ignored. upstreamMS < 0 means no upstream
// time.
func (t *Tracker) ObserveUpstream(hostID string, ts int64, upstreamError bool, upstreamMS int64) {
	nowMS := t.now().UnixMilli()
	if ts > nowMS+minuteMS || ts < nowMS-trackerMinutes*minuteMS {
		return
	}
	cur := nowMS / minuteMS
	minute := min(ts/minuteMS, cur) // a line from the next minute counts in the current one
	if minute <= cur-trackerMinutes {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.known != nil && !t.known[hostID] {
		return
	}
	bs := t.hosts[hostID]
	if bs == nil {
		bs = new([trackerMinutes]bucket)
		t.hosts[hostID] = bs
	}
	b := &bs[minute%trackerMinutes]
	if b.minute != minute {
		*b = bucket{minute: minute}
	}
	b.requests++
	if upstreamError {
		b.errors++
	}
	if upstreamMS >= 0 {
		b.samples++
		b.msSum += upstreamMS
	}
}

// Window is the traffic of a host in a time window. AvgMS is the average upstream time, -1 without samples.
type Window struct{ Requests, Errors, AvgMS int }

// Window sums the given number of full minutes before now plus the current minute (at most 59 full minutes).
func (t *Tracker) Window(hostID string, minutes int) Window {
	minutes = max(0, min(minutes, trackerMinutes-1))
	cur := t.now().UnixMilli() / minuteMS

	t.mu.Lock()
	defer t.mu.Unlock()
	w := Window{AvgMS: -1}
	bs := t.hosts[hostID]
	if bs == nil {
		return w
	}
	var samples int
	var msSum int64
	for m := cur - int64(minutes); m <= cur; m++ {
		b := &bs[m%trackerMinutes]
		if b.minute != m {
			continue
		}
		w.Requests += b.requests
		w.Errors += b.errors
		samples += b.samples
		msSum += b.msSum
	}
	if samples > 0 {
		w.AvgMS = int(msSum / int64(samples))
	}
	return w
}

// SetHosts sets the hosts that exist; buckets of other hosts are dropped and their lines are ignored from now on.
func (t *Tracker) SetHosts(ids map[string]bool) {
	known := make(map[string]bool, len(ids))
	for id, ok := range ids {
		if ok {
			known[id] = true
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.known = known
	for id := range t.hosts {
		if !known[id] {
			delete(t.hosts, id)
		}
	}
}

// passiveOutcome evaluates a passive check (Ruling 8): it fails when the window has at least min_requests requests
// and an error rate of at least error_rate_percent; anything else, also no traffic, is a success.
func passiveOutcome(c PassiveConfig, w Window) Outcome {
	if w.Requests >= c.MinRequests && w.Requests > 0 && w.Errors*100 >= c.ErrorRatePercent*w.Requests {
		return Outcome{MS: w.AvgMS, Error: fmt.Sprintf("error rate %d%% (%d of %d requests)", w.Errors*100/w.Requests, w.Errors, w.Requests)}
	}
	return Outcome{OK: true, MS: w.AvgMS}
}
