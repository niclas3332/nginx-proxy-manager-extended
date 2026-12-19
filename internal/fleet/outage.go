package fleet

import (
	"sort"
	"time"
)

// outageTracker decides which offline instances the controller reports. It is pure: Tick gets the time and the
// current offline set and returns what to publish, resolve and whether an own outage just ended.
//
// Rules: an instance offline for at least delay is published once and resolved when it is back. When at least
// two instances exist and all of them went offline within window of each other, the controller lost its own
// connection: nothing is published until one is back; then own = {first down, first up}. Instances still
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
		var first, last time.Time
		for _, since := range states {
			if first.IsZero() || since.Before(first) {
				first = since
			}
			if since.After(last) {
				last = since
			}
		}
		if last.Sub(first) <= o.window && now.Sub(first) >= o.delay {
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
