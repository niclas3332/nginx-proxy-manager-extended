package dnscheck

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/cfapi"
)

// MaxCloudflareCalls is the default bound of Cloudflare API calls of one check (zone lookups and record lists).
const MaxCloudflareCalls = 40

// Instance-wide budget of the DNS check's Cloudflare calls: half of Cloudflare's 1,200 requests per 5 minutes, so
// checks never use up the limit DNS management and ACME need (they are not counted here).
const (
	BudgetCalls  = 600
	BudgetWindow = 5 * time.Minute
)

// Budget is a sliding-window count of Cloudflare calls shared by every DNS check of the instance. Safe for concurrent
// use.
type Budget struct {
	mu     sync.Mutex
	calls  []time.Time
	limit  int
	window time.Duration
	now    func() time.Time
}

// NewBudget returns a budget of limit calls per window; now nil = time.Now.
func NewBudget(limit int, window time.Duration, now func() time.Time) *Budget {
	if now == nil {
		now = time.Now
	}
	return &Budget{limit: limit, window: window, now: now}
}

func (b *Budget) prune(now time.Time) {
	i := 0
	for i < len(b.calls) && now.Sub(b.calls[i]) >= b.window {
		i++
	}
	b.calls = b.calls[i:]
}

// Available reports whether at least one call is left.
func (b *Budget) Available() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.prune(b.now())
	return len(b.calls) < b.limit
}

// take counts one call; false when the window is full.
func (b *Budget) take() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.prune(now)
	if len(b.calls) >= b.limit {
		return false
	}
	b.calls = append(b.calls, now)
	return true
}

// Zone cache lifetimes: a found zone 10 minutes, a name that is no zone of the credential 1 minute.
const (
	zoneCacheTTL     = 10 * time.Minute
	zoneCacheMissTTL = time.Minute
)

// ZoneCache keeps zone-name → zone lookups per credential across checks, so repeated checks do not ask Cloudflare
// for the same zones again. Safe for concurrent use.
type ZoneCache struct {
	mu  sync.Mutex
	m   map[string]zoneCacheEntry
	now func() time.Time
}

type zoneCacheEntry struct {
	zone  cfapi.Zone
	found bool
	at    time.Time
}

// NewZoneCache returns an empty cache; now nil = time.Now.
func NewZoneCache(now func() time.Time) *ZoneCache {
	if now == nil {
		now = time.Now
	}
	return &ZoneCache{m: map[string]zoneCacheEntry{}, now: now}
}

func (zc *ZoneCache) get(key string) (zoneCacheEntry, bool) {
	if zc == nil {
		return zoneCacheEntry{}, false
	}
	zc.mu.Lock()
	defer zc.mu.Unlock()
	e, ok := zc.m[key]
	if !ok {
		return e, false
	}
	ttl := zoneCacheMissTTL
	if e.found {
		ttl = zoneCacheTTL
	}
	if zc.now().Sub(e.at) >= ttl {
		delete(zc.m, key)
		return e, false
	}
	return e, true
}

func (zc *ZoneCache) put(key string, z cfapi.Zone, found bool) {
	if zc == nil {
		return
	}
	zc.mu.Lock()
	defer zc.mu.Unlock()
	if len(zc.m) >= 10000 {
		now := zc.now()
		for k, e := range zc.m {
			if now.Sub(e.at) >= zoneCacheMissTTL {
				delete(zc.m, k)
			}
		}
		if len(zc.m) >= 10000 {
			zc.m = map[string]zoneCacheEntry{}
		}
	}
	zc.m[key] = zoneCacheEntry{zone: z, found: found, at: zc.now()}
}

// Cloudflare reads the records of a zone through the Cloudflare API with the linked credentials (read-only). Errors
// are fixed texts (cfapi): never a token, URL or answer body.
type Cloudflare struct {
	// Clients are the linked credentials, tried in order until one sees the zone.
	Clients []*cfapi.Client
	// IDs are the credential IDs of Clients (same order); with Cache they key the zone lookups across checks.
	IDs []string
	// Cache keeps zone lookups across checks (nil = only within this check).
	Cache *ZoneCache
	// MaxCalls bounds the Cloudflare API calls of this check (0 = MaxCloudflareCalls).
	MaxCalls int
	// Budget is the instance-wide budget of every check (nil = none).
	Budget *Budget

	mu     sync.Mutex
	zones  map[string]cfZone
	calls  int
	paused bool
}

// Paused reports whether the instance-wide budget stopped a Cloudflare lookup of this check.
func (cf *Cloudflare) Paused() bool {
	cf.mu.Lock()
	defer cf.mu.Unlock()
	return cf.paused
}

type cfZone struct {
	client *cfapi.Client
	id     string
	name   string
}

// Linked reports whether a credential is linked.
func (cf *Cloudflare) Linked() bool { return cf != nil && len(cf.Clients) > 0 }

var (
	errCFZone   = errors.New("no linked Cloudflare credential can read this zone")
	errCFBudget = errors.New("too many Cloudflare lookups in one check; check fewer domains at once")
	// ErrCFPaused: the instance-wide budget of Cloudflare calls is used up for now.
	ErrCFPaused = errors.New("Cloudflare check paused for a few minutes")
)

// spend counts one Cloudflare API call against the check's and the instance's budget; the error says which is used up.
func (cf *Cloudflare) spend() error {
	limit := cf.MaxCalls
	if limit <= 0 {
		limit = MaxCloudflareCalls
	}
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if cf.calls >= limit {
		return errCFBudget
	}
	if !cf.Budget.take() {
		cf.paused = true
		return ErrCFPaused
	}
	cf.calls++
	return nil
}

// zoneByName looks up one zone name with one credential: from the cache, else one API call (counted).
func (cf *Cloudflare) zoneByName(ctx context.Context, i int, name string) (cfapi.Zone, error) {
	key := ""
	if i < len(cf.IDs) && cf.IDs[i] != "" {
		key = cf.IDs[i] + "\x00" + name
		if e, ok := cf.Cache.get(key); ok {
			if !e.found {
				return cfapi.Zone{}, cfapi.ErrNotFound
			}
			return e.zone, nil
		}
	}
	if err := cf.spend(); err != nil {
		return cfapi.Zone{}, err
	}
	z, err := cf.Clients[i].ZoneByName(ctx, name)
	switch {
	case err == nil:
		if key != "" {
			cf.Cache.put(key, z, true)
		}
	case errors.Is(err, cfapi.ErrNotFound):
		if key != "" {
			cf.Cache.put(key, cfapi.Zone{}, false)
		}
	}
	return z, err
}

// zone returns the client, ID and name of the zone that holds name, asking each linked credential in turn (cached
// for this check, zone lookups also across checks with Cache). hint is the zone DNS found for the name (its NS
// records): only it is looked up; without a hint every label suffix, longest first (a delegated sub-zone wins).
func (cf *Cloudflare) zone(ctx context.Context, name, hint string) (cfZone, error) {
	cf.mu.Lock()
	z, ok := cf.zones[name]
	cf.mu.Unlock()
	if ok {
		return z, nil
	}
	cands := cfapi.ZoneCandidates(name)
	if hint != "" && slices.Contains(cands, hint) {
		cands = []string{hint}
	}
	var firstErr error
	for i := range cf.Clients {
		for _, cand := range cands {
			got, err := cf.zoneByName(ctx, i, cand)
			if errors.Is(err, cfapi.ErrNotFound) {
				continue
			}
			if err != nil {
				if errors.Is(err, errCFBudget) || errors.Is(err, ErrCFPaused) {
					return cfZone{}, err
				}
				if firstErr == nil {
					firstErr = err
				}
				break
			}
			z = cfZone{client: cf.Clients[i], id: got.ID, name: strings.ToLower(got.Name)}
			cf.mu.Lock()
			if cf.zones == nil {
				cf.zones = map[string]cfZone{}
			}
			cf.zones[name] = z
			cf.mu.Unlock()
			return z, nil
		}
	}
	if firstErr != nil {
		return cfZone{}, firstErr
	}
	return cfZone{}, errCFZone
}

// Records returns the origin addresses of name as the Cloudflare zone that holds it has them (A/AAAA contents; a CNAME
// target is resolved with r) and whether one of the records is proxied. A name without records falls back to the
// zone's wildcard record one level up. No records at all is no error (empty list).
func (cf *Cloudflare) Records(ctx context.Context, name, zoneHint string, r Resolver) ([]netip.Addr, bool, error) {
	z, err := cf.zone(ctx, name, zoneHint)
	if err != nil {
		return nil, false, err
	}
	names := []string{name}
	if i := strings.IndexByte(name, '.'); i > 0 && !strings.HasPrefix(name, "*.") && name != z.name {
		names = append(names, "*"+name[i:])
	}
	for _, n := range names {
		if err := cf.spend(); err != nil {
			return nil, false, err
		}
		recs, err := z.client.ListRecords(ctx, z.id, n)
		if err != nil {
			return nil, false, err
		}
		var out []netip.Addr
		proxied, found := false, false
		for _, rec := range recs {
			switch rec.Type {
			case "A", "AAAA":
				if a, err := netip.ParseAddr(rec.Content); err == nil {
					out = append(out, a)
					found = true
					proxied = proxied || rec.Proxied
				}
			case "CNAME":
				found = true
				proxied = proxied || rec.Proxied
				target := strings.TrimSuffix(strings.ToLower(rec.Content), ".")
				for _, network := range []string{"ip4", "ip6"} {
					lctx, cancel := context.WithTimeout(ctx, LookupTimeout)
					a, err := r.LookupNetIP(lctx, network, target)
					cancel()
					if err == nil {
						out = append(out, a...)
					}
				}
			}
		}
		if found {
			return out, proxied, nil
		}
	}
	return nil, false, nil
}
