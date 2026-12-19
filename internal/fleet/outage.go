package fleet

import (
	"sort"
	"time"
)

// outageTracker decides which offline instances the controller reports. It is pure: Tick gets the time and the
// current offline set and returns what to publish, resolve and whether an own outage just ended.
//
// Rules: an instance offline for at least delay is published once and resolved when it is back. When every
// instance is offline and at least two of them, not yet published, went offline within window of the latest
// drop, the controller lost its own connection (instances that were down before do not count): nothing is
// published until one is back; then own = {first down of that group, first up}. Instances still
// offline after an own outage count their offline time from its end (they reconnect with backoff).
type outageTracker struct {
	delay, window time.Duration

	published map[string]bool
	ownFrom   time.Time // start of the own outage in progress; zero = none
	graceFrom time.Time // end of the last own outage
}

// Tick evaluates states (instance id → offline since; absent = online) of total instances.
func (o *outageTracker) Tick(now time.Time, states map[string]time.Time, total int) (publish, resolve []string, own *[2]time.Time) {
	if o.published == nil {
		o.published = map[string]bool{}
	}
	for id := range o.published {
		if _, off := states[id]; !off {
			resolve = append(resolve, id)
			delete(o.published, id)
		}
	}
	sort.Strings(resolve)

	allDown := total >= 2 && len(states) == total
	if !o.ownFrom.IsZero() {
		if allDown {
			return nil, resolve, nil
		}
		own = &[2]time.Time{o.ownFrom, now}
		o.graceFrom, o.ownFrom = now, time.Time{}
	} else if allDown {
		// The group is every instance that dropped within window of the latest drop and is not reported yet;
		// instances that were offline before (already published or down longer) do not break the rule.
		var first, last time.Time
		for id, since := range states {
			if !o.published[id] && since.After(last) {
				last = since
			}
		}
		n := 0
		for id, since := range states {
			if o.published[id] || last.Sub(since) > o.window {
				continue
			}
			n++
			if first.IsZero() || since.Before(first) {
				first = since
			}
		}
		if n >= 2 && now.Sub(first) >= o.delay {
			o.ownFrom = first
			return nil, resolve, nil
		}
	}

	for id, since := range states {
		if o.published[id] {
			continue
		}
		if since.Before(o.graceFrom) {
			since = o.graceFrom
		}
		if now.Sub(since) >= o.delay {
			publish = append(publish, id)
			o.published[id] = true
		}
	}
	sort.Strings(publish)
	return publish, resolve, own
}
