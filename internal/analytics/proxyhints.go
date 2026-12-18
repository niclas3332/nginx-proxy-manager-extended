package analytics

import (
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// maxHintAddrs bounds the addresses ProxyHints tracks; a new address above it replaces the one seen longest ago.
	maxHintAddrs = 1000
	// HintMinRequests is the number of requests in 24 hours from which an address becomes a suggestion.
	HintMinRequests = 50
	hintHours       = 24
)

// Forwarded header kinds of a request from an untrusted address (Request.Forwarded).
const (
	ForwardedCF  = "cf"  // CF-Connecting-IP
	ForwardedXFF = "xff" // X-Forwarded-For (without CF-Connecting-IP)
)

// ProxyHint is an address that sent requests with a forwarding header while no enabled proxy profile trusts it: a
// proxy (for example cloudflared) whose visitors npme logs as the proxy's address.
type ProxyHint struct {
	Address  netip.Addr
	Header   string // ForwardedCF or ForwardedXFF; cf once any request carried CF-Connecting-IP
	Requests int    // in the last 24 hours
	LastSeen time.Time
}

type hintEntry struct {
	header   string
	hours    [hintHours]int64 // unix hour of each bucket
	counts   [hintHours]int
	lastSeen int64 // unix ms
}

// ProxyHints counts, per source address, the requests of the last 24 hours that carried CF-Connecting-IP or
// X-Forwarded-For while the address is not trusted by any enabled proxy profile (log field fwd). It keeps only
// addresses and counts in memory, never header values. Observe runs on the pipeline worker.
type ProxyHints struct {
	now func() time.Time
	mu  sync.Mutex
	m   map[netip.Addr]*hintEntry
}

func NewProxyHints(now func() time.Time) *ProxyHints {
	if now == nil {
		now = time.Now
	}
	return &ProxyHints{now: now, m: map[netip.Addr]*hintEntry{}}
}

// Observe counts r when it came from an untrusted address with a forwarding header.
func (h *ProxyHints) Observe(r *Request) {
	if r.Forwarded == "" || !r.IP.IsValid() {
		return
	}
	hour := r.TS / 3600000
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.m[r.IP]
	if e == nil {
		if len(h.m) >= maxHintAddrs {
			var oldest netip.Addr
			var at int64
			for a, x := range h.m {
				if !oldest.IsValid() || x.lastSeen < at {
					oldest, at = a, x.lastSeen
				}
			}
			delete(h.m, oldest)
		}
		e = &hintEntry{}
		h.m[r.IP] = e
	}
	if e.header != ForwardedCF {
		e.header = r.Forwarded
	}
	i := int(hour % hintHours)
	if e.hours[i] != hour {
		e.hours[i], e.counts[i] = hour, 0
	}
	e.counts[i]++
	e.lastSeen = max(e.lastSeen, r.TS)
}

// Suggestions returns the addresses with at least min requests in the last 24 hours, most requests first.
func (h *ProxyHints) Suggestions(min int) []ProxyHint {
	now := h.now().UnixMilli() / 3600000
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []ProxyHint
	for a, e := range h.m {
		n := 0
		for i, hr := range e.hours {
			if hr > now-hintHours && hr <= now {
				n += e.counts[i]
			}
		}
		if n >= min {
			out = append(out, ProxyHint{Address: a, Header: e.header, Requests: n, LastSeen: time.UnixMilli(e.lastSeen).UTC()})
		}
	}
	slices.SortFunc(out, func(x, y ProxyHint) int {
		if x.Requests != y.Requests {
			return y.Requests - x.Requests
		}
		return x.Address.Compare(y.Address)
	})
	return out
}
