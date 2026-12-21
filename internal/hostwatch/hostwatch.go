// Package hostwatch resolves the host names that npme must never ban (hostname allow entries of the scanner, the fleet
// instance URLs, the analytics "own" list) and keeps their addresses. A failed lookup keeps the last good addresses,
// also across restarts (kv hostwatch.resolved), so a DNS outage never takes the protection away.
package hostwatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	// kvKey holds the last good answer of every watched name.
	kvKey = "hostwatch.resolved"
	// MaxAddrs is the most addresses kept per name.
	MaxAddrs = 16
	// Every is the period of the full resolve pass.
	Every = 5 * time.Minute
	// LookupTimeout bounds one lookup.
	LookupTimeout = 5 * time.Second
	// parallel is the number of lookups that run at once.
	parallel = 8
)

// Result is the state of one name.
type Result struct {
	// Addrs are the addresses of the last good answer (at most 16, sorted); kept when a later lookup fails.
	Addrs []netip.Addr
	// At is the time of the last good answer (zero = never resolved).
	At time.Time
	// Err is the error of the last lookup; empty when it succeeded.
	Err string
}

// Watcher resolves the watched names every 5 minutes and new names within a second.
type Watcher struct {
	st     *store.Store
	lookup func(ctx context.Context, name string) ([]netip.Addr, error)
	now    func() time.Time
	log    *slog.Logger

	mu       sync.Mutex
	owners   map[string][]string // owner → names
	results  map[string]Result
	resolved map[string]bool // names resolved (or tried) since the start
	// unclaimed are stored names no owner has set since Load; persist keeps them, so an owner that registers late
	// still finds its last good answers
	unclaimed map[string]bool
	onChange  []func()

	wake    chan struct{}
	writeMu sync.Mutex // one kv write at a time, in order
}

// New returns a Watcher. lookup nil = net.DefaultResolver.LookupNetIP "ip"; now nil = time.Now; log nil = slog.Default.
// st nil keeps nothing across restarts.
func New(st *store.Store, lookup func(ctx context.Context, name string) ([]netip.Addr, error), now func() time.Time, log *slog.Logger) *Watcher {
	if lookup == nil {
		lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		}
	}
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &Watcher{st: st, lookup: lookup, now: now, log: log, owners: map[string][]string{}, results: map[string]Result{},
		resolved: map[string]bool{}, unclaimed: map[string]bool{}, wake: make(chan struct{}, 1)}
}

// stored is one entry of kv hostwatch.resolved.
type stored struct {
	Addrs []string `json:"addrs"`
	At    int64    `json:"at"`
}

// Load reads the last good answers (kv hostwatch.resolved). Entries that do not parse are skipped.
func (w *Watcher) Load(ctx context.Context) error {
	if w.st == nil {
		return nil
	}
	v, ok, err := w.st.KVGet(ctx, kvKey)
	if err != nil || !ok {
		return err
	}
	var m map[string]stored
	if err := json.Unmarshal([]byte(v), &m); err != nil {
		w.log.Warn("hostwatch: the stored answers cannot be read; resolving again", "error", err)
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for name, s := range m {
		var addrs []netip.Addr
		for _, a := range s.Addrs {
			if p, err := netip.ParseAddr(a); err == nil {
				addrs = append(addrs, p)
			}
		}
		addrs = clean(addrs)
		if len(addrs) == 0 {
			continue
		}
		if _, ok := w.results[name]; !ok {
			w.results[name] = Result{Addrs: addrs, At: time.UnixMilli(s.At)}
			w.unclaimed[name] = true
		}
	}
	return nil
}

// OnChange adds fn, called after a resolve changed the addresses or the error of a name (also after ResolveNow). fn
// runs without a lock held and must not block.
func (w *Watcher) OnChange(fn func()) {
	if fn == nil {
		return
	}
	w.mu.Lock()
	w.onChange = append(w.onChange, fn)
	w.mu.Unlock()
}

// Set replaces the names of owner (scanner.local, scanner.shared, fleet.urls, analytics.own). It never blocks; names
// not resolved since the start are resolved by Run within a second.
func (w *Watcher) Set(owner string, names []string) {
	w.mu.Lock()
	if len(names) == 0 {
		delete(w.owners, owner)
	} else {
		w.owners[owner] = slices.Clone(names)
	}
	fresh := false
	for _, n := range names {
		delete(w.unclaimed, n)
		if !w.resolved[n] {
			fresh = true
		}
	}
	w.mu.Unlock()
	if fresh {
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

// Get returns the state of name (zero Result when it was never resolved).
func (w *Watcher) Get(name string) Result {
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.results[name]
	r.Addrs = slices.Clone(r.Addrs)
	return r
}

// ResolveNow resolves names at once (5 s per name; the save path) and returns their state. A failed lookup keeps the
// last good addresses with Err set.
func (w *Watcher) ResolveNow(ctx context.Context, names []string) map[string]Result {
	w.resolve(ctx, names)
	out := make(map[string]Result, len(names))
	for _, n := range names {
		out[n] = w.Get(n)
	}
	return out
}

// Run resolves every watched name at once, then every 5 minutes, and new names within a second, until ctx ends.
func (w *Watcher) Run(ctx context.Context) {
	w.resolve(ctx, w.watched())
	t := time.NewTicker(Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.resolve(ctx, w.watched())
		case <-w.wake:
			w.mu.Lock()
			var fresh []string
			for _, n := range w.watchedLocked() {
				if !w.resolved[n] {
					fresh = append(fresh, n)
				}
			}
			w.mu.Unlock()
			w.resolve(ctx, fresh)
		}
	}
}

func (w *Watcher) watched() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.watchedLocked()
}

// watchedLocked returns every name of every owner once, sorted. The caller holds mu.
func (w *Watcher) watchedLocked() []string {
	var out []string
	for _, l := range w.owners {
		for _, n := range l {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return out
}

// resolve looks up names (at most 8 at once), stores the results, writes the good answers to kv and calls the change
// hooks when something changed.
func (w *Watcher) resolve(ctx context.Context, names []string) {
	if len(names) == 0 {
		return
	}
	type answer struct {
		name  string
		addrs []netip.Addr
		err   error
	}
	answers := make([]answer, len(names))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			lctx, cancel := context.WithTimeout(ctx, LookupTimeout)
			defer cancel()
			addrs, err := w.lookup(lctx, n)
			addrs = clean(addrs)
			if err == nil && len(addrs) == 0 {
				err = errors.New("no addresses")
			}
			answers[i] = answer{name: n, addrs: addrs, err: err}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return // a stop cancels the lookups: their errors are not answers
	}
	now := w.now()
	changed, good := false, false
	w.mu.Lock()
	for _, a := range answers {
		w.resolved[a.name] = true
		old, had := w.results[a.name]
		r := old
		if a.err != nil {
			r.Err = errText(a.err)
		} else {
			r = Result{Addrs: a.addrs, At: now}
			good = true
		}
		if !had || r.Err != old.Err || !slices.Equal(r.Addrs, old.Addrs) {
			changed = true
		}
		w.results[a.name] = r
	}
	hooks := slices.Clone(w.onChange)
	w.mu.Unlock()
	if good {
		w.persist(context.WithoutCancel(ctx))
	}
	for _, a := range answers {
		if a.err != nil {
			w.log.Warn("hostwatch: lookup failed; keeping the last good addresses", "name", a.name, "error", errText(a.err))
		}
	}
	if changed {
		for _, fn := range hooks {
			fn()
		}
	}
}

// persist writes the good answers of the watched names and of the stored names no owner has set yet (kv
// hostwatch.resolved).
func (w *Watcher) persist(ctx context.Context) {
	if w.st == nil {
		return
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	w.mu.Lock()
	m := map[string]stored{}
	names := w.watchedLocked()
	for n := range w.unclaimed {
		names = append(names, n)
	}
	for _, n := range names {
		r := w.results[n]
		if len(r.Addrs) == 0 {
			continue
		}
		s := stored{At: r.At.UnixMilli(), Addrs: make([]string, len(r.Addrs))}
		for i, a := range r.Addrs {
			s.Addrs[i] = a.String()
		}
		m[n] = s
	}
	w.mu.Unlock()
	b, err := json.Marshal(m)
	if err == nil {
		err = w.st.KVSet(ctx, kvKey, string(b))
	}
	if err != nil {
		w.log.Error("hostwatch: storing the answers failed", "error", err)
	}
}

// clean unmaps, drops zones and invalid or duplicate addresses, sorts and keeps at most 16.
func clean(in []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(in))
	for _, a := range in {
		if !a.IsValid() {
			continue
		}
		a = a.WithZone("").Unmap()
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	if len(out) > MaxAddrs {
		out = out[:MaxAddrs]
	}
	return out
}

// errText is a short error text without the resolver's address.
func errText(err error) string {
	var de *net.DNSError
	if errors.As(err, &de) {
		switch {
		case de.IsNotFound:
			return "name not found"
		case de.IsTimeout:
			return "lookup timed out"
		}
		return "lookup failed"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "lookup timed out"
	}
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.TrimSpace(fmt.Sprint(s))
}

// NormalizeName returns the canonical form of a watched host name (scanner hostname allow entries, the analytics own
// list): lowercase, a trailing dot dropped, at most 253 characters, labels of a-z, 0-9 and - (1..63 characters, not
// starting or ending with -), at least one dot, not an IP address, no wildcard.
func NormalizeName(v string) (string, error) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(v)), ".")
	switch {
	case n == "":
		return "", fmt.Errorf("must be a host name")
	case len(n) > 253:
		return "", fmt.Errorf("at most 253 characters")
	case strings.Contains(n, "*"):
		return "", fmt.Errorf("must not contain a wildcard")
	case !strings.Contains(n, "."):
		return "", fmt.Errorf("must hold at least one dot (a full domain name)")
	}
	if _, err := netip.ParseAddr(n); err == nil {
		return "", fmt.Errorf("must be a host name, not an IP address (add addresses as cidr)")
	}
	for _, l := range strings.Split(n, ".") {
		if len(l) < 1 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("every label must have 1..63 characters and must not start or end with -")
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("may only contain a-z, 0-9, - and dots")
			}
		}
	}
	return n, nil
}
