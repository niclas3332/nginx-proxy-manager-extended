package fleet

import (
	"strings"
	"sync"
	"time"
)

// Limits of failed fleet connects (/api/fleet/connect). SSH public-key auth cannot be guessed, so these only bound the
// handshake work and the log noise; they are much looser than the login limiter that /api/fleet/pair keeps. A failure
// counts per client address and presented key, so a stale member behind the same address (NAT, Cloudflare) never
// locks out the real controller.
const (
	connectWindow     = 15 * time.Minute
	connectMaxPerKey  = 10  // failures of one key from one address
	connectMaxPerAddr = 120 // failures of any key (or none) from one address
	connectMaxKeys    = 10000
)

// connectLimiter counts failed fleet connects per address and per address + key fingerprint, in memory.
type connectLimiter struct {
	mu    sync.Mutex
	now   func() time.Time
	fails map[string][]time.Time
	sweep time.Time
}

func newConnectLimiter(now func() time.Time) *connectLimiter {
	return &connectLimiter{now: now, fails: map[string][]time.Time{}}
}

func addrKey(ip string) string    { return "a|" + ip }
func keyKey(ip, fp string) string { return "k|" + ip + "|" + fp }
func (l *connectLimiter) limit(k string) int {
	if k[0] == 'a' {
		return connectMaxPerAddr
	}
	return connectMaxPerKey
}

// prune drops failures outside the window. Caller holds mu.
func (l *connectLimiter) prune(k string, now time.Time) []time.Time {
	list := l.fails[k]
	i := 0
	for i < len(list) && !list[i].After(now.Add(-connectWindow)) {
		i++
	}
	if list = list[i:]; len(list) == 0 {
		delete(l.fails, k)
		return nil
	}
	l.fails[k] = list
	return list
}

// wait returns how long k stays blocked (0 = allowed).
func (l *connectLimiter) wait(k string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	list := l.prune(k, now)
	if n := l.limit(k); len(list) >= n {
		return list[len(list)-n].Add(connectWindow).Sub(now)
	}
	return 0
}

// fail records a failure of every key in keys.
func (l *connectLimiter) fail(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	// The full sweep runs at most once a second, also while the table is over its bound.
	if now.Sub(l.sweep) >= time.Second {
		for k := range l.fails {
			l.prune(k, now)
		}
		l.sweep = now
	}
	for _, k := range keys {
		if len(l.fails) > connectMaxKeys && l.fails[k] == nil {
			continue // memory bound: no new key of either kind while the table is full (SSH key auth stays the protection)
		}
		if list := l.prune(k, now); len(list) < l.limit(k) {
			l.fails[k] = append(list, now)
		}
	}
}

// reset clears the failures of a key that logged in.
func (l *connectLimiter) reset(k string) {
	l.mu.Lock()
	delete(l.fails, k)
	l.mu.Unlock()
}

// resetKey drops every address + key entry of the key fingerprint fp (after a successful pairing of that key).
func (l *connectLimiter) resetKey(fp string) {
	suffix := "|" + fp
	l.mu.Lock()
	for k := range l.fails {
		if k[0] == 'k' && strings.HasSuffix(k, suffix) {
			delete(l.fails, k)
		}
	}
	l.mu.Unlock()
}
