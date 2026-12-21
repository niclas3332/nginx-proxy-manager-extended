package analytics

import (
	"errors"
	"sync"
	"sync/atomic"
)

var (
	// ErrTooManyStreams: Subscribe found the maximum number of subscriptions,
	// in total or for the key.
	ErrTooManyStreams = errors.New("too many live streams")
	// ErrLiveClosed: Subscribe after Close (the server is stopping).
	ErrLiveClosed = errors.New("live stream closed")
)

// Live hands the requests the pipeline handles to the live stream
// subscribers. Publish never blocks: a subscriber whose buffer is full misses
// the row, and the row is counted in its dropped counter.
type Live struct {
	max, maxPerKey, buffer int

	mu     sync.RWMutex // Publish holds the read lock; channels are closed under the write lock
	subs   map[*Subscription]struct{}
	perKey map[string]int
	closed bool
	n      atomic.Int32 // len(subs), read by Active without the lock
}

// NewLive returns a hub for at most maxStreams subscriptions, at most
// maxPerKey of them with the same key, with buffer rows each.
func NewLive(maxStreams, maxPerKey, buffer int) *Live {
	return &Live{max: maxStreams, maxPerKey: maxPerKey, buffer: buffer, subs: map[*Subscription]struct{}{}, perKey: map[string]int{}}
}

// Subscription receives the rows that match its filter on C. C is closed by
// Close and by Live.Close.
type Subscription struct {
	C <-chan RequestRow

	c       chan RequestRow
	key     string
	f       Filter
	l       *Live
	dropped atomic.Int64
}

// Subscribe adds a subscription of key (the caller, such as a user or token)
// for the rows that match f (From and To are not used). It returns
// ErrTooManyStreams at the maximum in total or for key, and ErrLiveClosed
// after Close.
func (l *Live) Subscribe(key string, f Filter) (*Subscription, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, ErrLiveClosed
	}
	if len(l.subs) >= l.max || l.perKey[key] >= l.maxPerKey {
		return nil, ErrTooManyStreams
	}
	c := make(chan RequestRow, l.buffer)
	s := &Subscription{C: c, c: c, key: key, f: f, l: l}
	l.subs[s] = struct{}{}
	l.perKey[key]++
	l.n.Store(int32(len(l.subs)))
	return s, nil
}

// Active reports whether there is any subscription. The pipeline checks it
// before it builds the RequestRow.
func (l *Live) Active() bool { return l.n.Load() > 0 }

// Publish sends r to every subscription whose filter matches. It never
// blocks: a full buffer counts the row as dropped for that subscription.
func (l *Live) Publish(r RequestRow) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for s := range l.subs {
		if !s.f.Match(r) {
			continue
		}
		select {
		case s.c <- r:
		default:
			s.dropped.Add(1)
		}
	}
}

// Close closes every subscription channel; later Subscribe calls return
// ErrLiveClosed. It is idempotent.
func (l *Live) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.closed = true
	for s := range l.subs {
		close(s.c)
	}
	clear(l.subs)
	clear(l.perKey)
	l.n.Store(0)
}

// TakeDropped returns the number of rows dropped since the last call and resets it.
func (s *Subscription) TakeDropped() int64 { return s.dropped.Swap(0) }

// Close removes the subscription and closes C. It is idempotent.
func (s *Subscription) Close() {
	l := s.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.subs[s]; !ok {
		return // already closed, also by Live.Close
	}
	delete(l.subs, s)
	if l.perKey[s.key]--; l.perKey[s.key] <= 0 {
		delete(l.perKey, s.key)
	}
	close(s.c)
	l.n.Store(int32(len(l.subs)))
}

// RequestRow returns the row as the request list shows it: ID 0 (not stored
// yet), host ID "_" for the default server, the IP only when the privacy
// level keeps one, and never the visitor hash.
func (r Row) RequestRow() RequestRow {
	out := RequestRow{
		TS: r.TS, HostID: apiHostID(r.HostID), Domain: r.Domain, Method: r.Method, Path: r.Path, Query: r.Query,
		Status: r.Status, Proto: r.Proto, BytesOut: r.BytesOut, BytesIn: r.BytesIn, RequestMS: r.RequestMS, UpstreamMS: r.UpstreamMS,
		UpstreamAddr: r.UpstreamAddr, UpstreamStatus: r.UpstreamStatus, UpstreamError: r.UpstreamError,
		IPAnonAt: r.IPAnonAt, Country: r.Country, Region: r.Region, City: r.City, ASN: int64(r.ASN), ASNOrg: r.ASNOrg,
		UserAgent: r.UA, Browser: r.Browser, OS: r.OS, Device: r.Device, Bot: r.Bot,
		Referrer: r.Referrer, ReferrerDomain: r.ReferrerDomain, TLS: r.TLS, Cache: r.Cache, RequestID: r.RequestID, CFRay: r.CFRay,
		LongLived: r.LongLived, Traffic: TrafficName(r.Traffic), Blocked: BlockName(r.BlockClass), Rule: RuleName(r.Rule),
	}
	if r.IPState < 2 {
		out.IP = r.IP
	}
	if r.IPState >= 0 && r.IPState < len(ipStates) {
		out.IPState = ipStates[r.IPState]
	}
	return out
}
