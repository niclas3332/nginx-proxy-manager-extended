package scanner

import (
	"cmp"
	"math"
	"net/netip"
	"slices"
	"time"
)

const (
	// maxTracked is the most addresses the tracker scores at once.
	maxTracked = 50000
	// maxSuspectHosts is the most host IDs kept per address.
	maxSuspectHosts = 5
	// maxSuspectPatterns is the most patterns a Suspect reports.
	maxSuspectPatterns = 5
)

// minuteBucket counts one minute of one address (8 bytes); minute is unixMinute, 0 = unused.
type minuteBucket struct {
	minute         uint32
	hits, notFound uint16
}

// unixMinute returns the minutes since the Unix epoch (fits uint32 until the year 10 000); 0 for
// times before 1970-01-01 00:01 UTC.
func unixMinute(t time.Time) uint32 {
	return uint32(min(max(t.Unix()/60, 0), math.MaxUint32))
}

// suspect is the score of one address: a ring of one-minute buckets (window_minutes is at most 60).
type suspect struct {
	buckets  [60]minuteBucket
	patterns map[string]int
	hosts    []string // ≤ maxSuspectHosts
	last     time.Time
}

// Suspect is a snapshot of one scored address.
type Suspect struct {
	IP             netip.Addr
	Hits, NotFound int
	Patterns       []string // by count desc, ≤ 5
	HostIDs        []string
	LastHit        time.Time
}

// tracker scores addresses in memory. It is not safe for concurrent use: the caller holds its lock.
// Every call except sweep and top costs O(1).
type tracker struct {
	m map[netip.Addr]*suspect
	// refused counts new addresses not tracked because the table was full.
	refused uint64
	// fullSweep is the time of the last sweep started by a full table (at most one per minute).
	fullSweep time.Time
}

// observe records one hit (pattern != "") and/or one 404 and reports whether the address reached a
// threshold. The Suspect is only filled when it did. 404s only count while not_found_threshold is
// on; otherwise a plain 404 is ignored (it neither creates an entry nor keeps one alive). A full
// table first drops addresses without a hit inside the window, then refuses new addresses.
func (t *tracker) observe(ip netip.Addr, at time.Time, pattern, hostID string, notFound bool, set Settings) (Suspect, bool) {
	notFound = notFound && set.NotFoundThreshold > 0
	minute := unixMinute(at)
	if (pattern == "" && !notFound) || minute == 0 {
		return Suspect{}, false
	}
	ip = ip.WithZone("").Unmap()
	window := clampWindow(set.WindowMinutes)
	s := t.m[ip]
	if s == nil {
		if t.m == nil {
			t.m = make(map[netip.Addr]*suspect)
		}
		if len(t.m) >= maxTracked {
			if !at.Before(t.fullSweep.Add(time.Minute)) || at.Before(t.fullSweep) {
				t.fullSweep = at
				t.sweep(at, time.Duration(window)*time.Minute)
			}
			if len(t.m) >= maxTracked {
				t.refused++
				return Suspect{}, false
			}
		}
		s = &suspect{}
		t.m[ip] = s
	}
	b := &s.buckets[minute%uint32(len(s.buckets))]
	if b.minute > minute {
		return Suspect{}, false // older than the ring
	}
	if b.minute != minute {
		*b = minuteBucket{minute: minute}
	}
	if pattern != "" {
		b.hits = satInc(b.hits)
		if s.patterns == nil {
			s.patterns = make(map[string]int)
		}
		s.patterns[pattern]++
	}
	if notFound {
		b.notFound = satInc(b.notFound)
	}
	if hostID != "" && len(s.hosts) < maxSuspectHosts && !slices.Contains(s.hosts, hostID) {
		s.hosts = append(s.hosts, hostID)
	}
	if at.After(s.last) {
		s.last = at
	}
	hits, nf := s.count(minute, window)
	if hits < set.Threshold && (set.NotFoundThreshold <= 0 || nf < set.NotFoundThreshold) {
		return Suspect{}, false
	}
	return s.snapshot(ip, hits, nf), true
}

// forget drops the score of ip (after a block or an unblock).
func (t *tracker) forget(ip netip.Addr) {
	delete(t.m, ip.WithZone("").Unmap())
}

// sweep drops addresses without a scored request (a pattern hit, or a 404 while not_found_threshold
// is on) in the window before now.
func (t *tracker) sweep(now time.Time, window time.Duration) {
	for ip, s := range t.m {
		if now.Sub(s.last) >= window {
			delete(t.m, ip)
		}
	}
}

// top returns up to n addresses with a hit in the window before now, by hits, then 404s, then the
// latest hit.
func (t *tracker) top(n int, now time.Time, window time.Duration) []Suspect {
	minutes := clampWindow(int(window / time.Minute))
	cur := unixMinute(now)
	var out []Suspect
	for ip, s := range t.m {
		if now.Sub(s.last) >= window {
			continue
		}
		hits, nf := s.count(cur, minutes)
		out = append(out, s.snapshot(ip, hits, nf))
	}
	slices.SortFunc(out, func(a, b Suspect) int {
		return cmp.Or(cmp.Compare(b.Hits, a.Hits), cmp.Compare(b.NotFound, a.NotFound), b.LastHit.Compare(a.LastHit), a.IP.Compare(b.IP))
	})
	if len(out) > n {
		out = out[:max(n, 0)]
	}
	return out
}

// len returns the number of tracked addresses.
func (t *tracker) len() int { return len(t.m) }

// count sums the buckets of the window minutes up to and including cur.
func (s *suspect) count(cur uint32, window int) (hits, notFound int) {
	for _, b := range s.buckets {
		if b.minute != 0 && uint64(b.minute)+uint64(window) > uint64(cur) && b.minute <= cur {
			hits += int(b.hits)
			notFound += int(b.notFound)
		}
	}
	return hits, notFound
}

func (s *suspect) snapshot(ip netip.Addr, hits, notFound int) Suspect {
	patterns := make([]string, 0, len(s.patterns))
	for p := range s.patterns {
		patterns = append(patterns, p)
	}
	slices.SortFunc(patterns, func(a, b string) int {
		return cmp.Or(cmp.Compare(s.patterns[b], s.patterns[a]), cmp.Compare(a, b))
	})
	if len(patterns) > maxSuspectPatterns {
		patterns = patterns[:maxSuspectPatterns]
	}
	return Suspect{IP: ip, Hits: hits, NotFound: notFound, Patterns: patterns, HostIDs: slices.Clone(s.hosts), LastHit: s.last}
}

// clampWindow keeps the window inside the ring of 60 buckets.
func clampWindow(m int) int { return min(max(m, 1), 60) }

func satInc(v uint16) uint16 {
	if v == math.MaxUint16 {
		return v
	}
	return v + 1
}
