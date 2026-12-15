package auth

import (
	"sync"
	"time"
)

const (
	loginWindow      = 15 * time.Minute
	loginMaxFailures = 5
	sweepInterval    = time.Minute
	// inFlightWait is the Retry-After when only running attempts fill the slots.
	inFlightWait = time.Second
)

// LoginLimiter counts failed and running attempts per key (client address) in memory.
type LoginLimiter struct {
	mu       sync.Mutex
	now      func() time.Time
	fails    map[string][]time.Time
	inFlight map[string]int
	// lastSweep is when a failure last removed expired entries of all keys.
	lastSweep time.Time
}

func NewLoginLimiter(now func() time.Time) *LoginLimiter {
	return &LoginLimiter{now: now, fails: map[string][]time.Time{}, inFlight: map[string]int{}}
}

// prune drops failures outside the window. Caller holds mu.
func (l *LoginLimiter) prune(key string, now time.Time) []time.Time {
	list := l.fails[key]
	i := 0
	for i < len(list) && !list[i].After(now.Add(-loginWindow)) {
		i++
	}
	list = list[i:]
	if len(list) == 0 {
		delete(l.fails, key)
		return nil
	}
	l.fails[key] = list
	return list
}

// Reserve takes a slot for one attempt of key. Failures plus running attempts
// of a key never exceed the maximum. If ok is false, wait is the time until a
// retry can succeed. If ok is true, the caller must call done exactly once:
// done(true) turns the slot into a failure, done(false) frees it.
func (l *LoginLimiter) Reserve(key string) (done func(failed bool), wait time.Duration, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	list := l.prune(key, now)
	if len(list) >= loginMaxFailures {
		return nil, list[len(list)-loginMaxFailures].Add(loginWindow).Sub(now), false
	}
	if len(list)+l.inFlight[key] >= loginMaxFailures {
		return nil, inFlightWait, false
	}
	l.inFlight[key]++
	var once sync.Once
	return func(failed bool) { once.Do(func() { l.release(key, failed) }) }, 0, true
}

func (l *LoginLimiter) release(key string, failed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inFlight[key]--; l.inFlight[key] <= 0 {
		delete(l.inFlight, key)
	}
	if !failed {
		return
	}
	now := l.now()
	if now.Sub(l.lastSweep) >= sweepInterval {
		for k := range l.fails {
			l.prune(k, now)
		}
		l.lastSweep = now
	}
	// Reserve already keeps the list at most loginMaxFailures long; this only guards that bound.
	if len(l.prune(key, now)) >= loginMaxFailures {
		return
	}
	l.fails[key] = append(l.fails[key], now)
}

// Reset clears the failures of key, for example after a successful login.
func (l *LoginLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}
