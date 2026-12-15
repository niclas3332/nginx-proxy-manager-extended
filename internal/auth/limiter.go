package auth

import (
	"sync"
	"time"
)

const (
	loginWindow      = 15 * time.Minute
	loginMaxFailures = 5
)

// LoginLimiter counts failed logins per IP in memory.
type LoginLimiter struct {
	mu    sync.Mutex
	now   func() time.Time
	fails map[string][]time.Time
}

func NewLoginLimiter(now func() time.Time) *LoginLimiter {
	return &LoginLimiter{now: now, fails: map[string][]time.Time{}}
}

// prune drops failures outside the window. Caller holds mu.
func (l *LoginLimiter) prune(ip string, now time.Time) []time.Time {
	list := l.fails[ip]
	i := 0
	for i < len(list) && !list[i].After(now.Add(-loginWindow)) {
		i++
	}
	list = list[i:]
	if len(list) == 0 {
		delete(l.fails, ip)
		return nil
	}
	l.fails[ip] = list
	return list
}

// Allowed reports whether ip may try to log in. If not, retryAfter is the wait time.
func (l *LoginLimiter) Allowed(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	list := l.prune(ip, now)
	if len(list) < loginMaxFailures {
		return true, 0
	}
	return false, list[0].Add(loginWindow).Sub(now)
}

func (l *LoginLimiter) Fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.prune(ip, now)
	l.fails[ip] = append(l.fails[ip], now)
}

func (l *LoginLimiter) Reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, ip)
}
