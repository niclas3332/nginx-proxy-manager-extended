package fleet

import (
	"maps"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// NoticeAnyWrite is the operation a changed notice names for every successful write through the REST API, also
// when the write changes no cached list (settings, tokens, backups, OAuth clients): the controller then asks the
// instance again for its live answers. Cached lists ignore it (not a cached operation).
const NoticeAnyWrite = "write"

// DefaultNoticeDebounce is the wait between the first change of a burst and the changed notice (spec §7.2).
const DefaultNoticeDebounce = time.Second

// Notices collects the cached lists that changed on this instance, so the member can tell the controller with a
// changed notice. It holds operation IDs only, never object data. Mark never blocks and takes only the Notices
// mutex, so services may call it under their own locks.
type Notices struct {
	debounce time.Duration
	c        chan struct{}
	// fired runs at every signal (the controller's own live answers become old); nil = nothing.
	fired atomic.Pointer[func()]

	mu      sync.Mutex
	pending map[string]struct{}
	timer   *time.Timer // runs from the first Mark of a burst until it signals
}

// NewNotices returns a Notices that signals debounce after the first Mark of a burst (0 = DefaultNoticeDebounce).
func NewNotices(debounce time.Duration) *Notices {
	if debounce <= 0 {
		debounce = DefaultNoticeDebounce
	}
	return &Notices{debounce: debounce, c: make(chan struct{}, 1), pending: map[string]struct{}{}}
}

// Mark records changed operations. A nil Notices ignores it.
func (n *Notices) Mark(ops ...string) {
	if n == nil || len(ops) == 0 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, op := range ops {
		n.pending[op] = struct{}{}
	}
	if n.timer == nil {
		n.timer = time.AfterFunc(n.debounce, n.fire)
	}
}

// onFire sets the function that runs at every signal, outside every lock. A nil Notices ignores it.
func (n *Notices) onFire(f func()) {
	if n != nil {
		n.fired.Store(&f)
	}
}

func (n *Notices) fire() {
	n.mu.Lock()
	n.timer = nil
	n.mu.Unlock()
	if f := n.fired.Load(); f != nil {
		(*f)()
	}
	select {
	case n.c <- struct{}{}:
	default:
	}
}

// C is signalled once debounce after the first Mark of a burst. A signal can come with nothing pending (Take
// returned the operations of a later burst already).
func (n *Notices) C() <-chan struct{} { return n.c }

// Take returns the pending operations, sorted and unique, and empties the set.
func (n *Notices) Take() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := slices.Sorted(maps.Keys(n.pending))
	clear(n.pending)
	return out
}

// Middleware marks the lists a write changed: after next returns with a 2xx status for a method other than GET,
// HEAD or OPTIONS, it marks ListsForPath of the request path, and NoticeAnyWrite unless the request was a dry run or
// a read with a body (the live operations with a body, the fleet live calls).
func (n *Notices) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status >= 200 && sw.status < 300 {
			ops := ListsForPath(r.URL.Path)
			if dry, _ := strconv.ParseBool(r.URL.Query().Get("dry_run")); !dry && !liveReadPath(r.URL.Path) {
				ops = append(ops, NoticeAnyWrite)
			}
			n.Mark(ops...)
		}
	})
}

// statusWriter records the status of an answer; Unwrap and Flush keep streaming and http.ResponseController working.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 && code >= 200 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
