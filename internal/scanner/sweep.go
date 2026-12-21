package scanner

import (
	"cmp"
	"context"
	"errors"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// Host sweep bounds (instance tracker and the controller's union tracker).
const (
	maxSweepAddrs     = 50000
	maxSweepHostsAddr = 64
	maxSweepNames     = 65536
	// sweepResend is how far a host's last request must move past its last report to report the address again.
	sweepResend = 60
	// maxSweepAgeMS caps the age of a reported host (a day: outside every window).
	maxSweepAgeMS = 24 * 60 * 60 * 1000
	// sweepIdentSkip marks a host whose requests never count (the admin host).
	sweepIdentSkip = "-"
)

// sweepHost is one host an address requested: the interned name, the last request and the last report (unix
// seconds; sent 0 = never reported).
type sweepHost struct {
	name, at, sent uint32
}

// sweepAddr are the hosts of one address (≤ 64; when full the oldest is replaced). dirty: a host is new or moved at
// least 60 s past its last report; dirtyAt is when the address became dirty, last its latest request (unix seconds).
type sweepAddr struct {
	hosts   []sweepHost
	dirty   bool
	dirtyAt uint32
	last    uint32
}

// sweepTracker counts the distinct hosts per address. It is not safe for concurrent use: the caller holds the
// service mutex. observe costs O(64).
type sweepTracker struct {
	ids   map[string]uint32
	names []string
	m     map[netip.Addr]*sweepAddr
	// refused counts addresses not tracked because the table was full, namesRefused names not interned because the
	// name table was full.
	refused, namesRefused uint64
	// seen is the latest request time observed (it only moves forward); fullSweep is seen at the last sweep started by
	// a full table and fullSweeps counts those sweeps. Request times are not monotonic (the union's ages differ per
	// host), so the once-a-minute limit uses seen.
	seen, fullSweep time.Time
	fullSweeps      uint64
}

// unixSec returns the unix seconds of t clamped to uint32 (0 before 1970).
func unixSec(t time.Time) uint32 {
	return uint32(min(max(t.Unix(), 0), math.MaxUint32))
}

// intern returns the ID of name; false when the name table is full.
func (t *sweepTracker) intern(name string) (uint32, bool) {
	if id, ok := t.ids[name]; ok {
		return id, true
	}
	if len(t.names) >= maxSweepNames {
		t.namesRefused++
		return 0, false
	}
	if t.ids == nil {
		t.ids = map[string]uint32{}
	}
	id := uint32(len(t.names))
	t.names = append(t.names, name)
	t.ids[name] = id
	return id, true
}

// inWindow reports whether a request at at counts at ref.
func inWindow(at, ref uint32, window time.Duration) bool {
	return int64(at) > int64(ref)-int64(window/time.Second)
}

// observe records a request of ip to the host name at at and reports the distinct hosts of ip inside the window and
// whether they reached threshold. A host counts while its last request is later than now − window (now = the latest
// request of ip). A full table first drops addresses without a host inside the window and then addresses with only
// one (at most once a minute of the latest request time seen), then refuses new addresses; a full name table refuses
// new names.
func (t *sweepTracker) observe(ip netip.Addr, name string, at time.Time, window time.Duration, threshold int) (distinct int, reached bool) {
	sec := unixSec(at)
	if sec == 0 {
		return 0, false
	}
	if at.After(t.seen) {
		t.seen = at
	}
	ip = ip.WithZone("").Unmap()
	a := t.m[ip]
	if a == nil {
		if t.m == nil {
			t.m = map[netip.Addr]*sweepAddr{}
		}
		if len(t.m) >= maxSweepAddrs {
			if t.fullSweep.IsZero() || !t.seen.Before(t.fullSweep.Add(time.Minute)) {
				t.fullSweep = t.seen
				t.fullSweeps++
				t.sweep(t.seen, window)
				if len(t.m) >= maxSweepAddrs {
					t.dropSingles(t.seen, window)
				}
			}
			if len(t.m) >= maxSweepAddrs {
				t.refused++
				return 0, false
			}
		}
	}
	id, ok := t.intern(name)
	if !ok {
		if a == nil {
			return 0, false
		}
		return a.count(max(sec, a.last), window), false
	}
	if a == nil {
		a = &sweepAddr{}
		t.m[ip] = a
	}
	i := slices.IndexFunc(a.hosts, func(h sweepHost) bool { return h.name == id })
	switch {
	case i >= 0:
		h := &a.hosts[i]
		if sec > h.at {
			h.at = sec
		}
		if int64(h.at)-int64(h.sent) >= sweepResend {
			a.markDirty(sec)
		}
	case len(a.hosts) < maxSweepHostsAddr:
		a.hosts = append(a.hosts, sweepHost{name: id, at: sec})
		a.markDirty(sec)
	default:
		oldest := 0
		for j, h := range a.hosts {
			if h.at < a.hosts[oldest].at {
				oldest = j
			}
		}
		a.hosts[oldest] = sweepHost{name: id, at: sec}
		a.markDirty(sec)
	}
	a.last = max(a.last, sec)
	distinct = a.count(a.last, window)
	return distinct, distinct >= threshold
}

func (a *sweepAddr) markDirty(sec uint32) {
	if !a.dirty {
		a.dirty, a.dirtyAt = true, sec
	}
}

// count returns the hosts whose last request is inside the window before ref.
func (a *sweepAddr) count(ref uint32, window time.Duration) int {
	n := 0
	for _, h := range a.hosts {
		if inWindow(h.at, ref, window) {
			n++
		}
	}
	return n
}

// hostNames returns up to n names of the hosts inside the window before ref, latest first.
func (t *sweepTracker) hostNames(a *sweepAddr, ref uint32, window time.Duration, n int) []string {
	hs := slices.Clone(a.hosts)
	slices.SortFunc(hs, func(x, y sweepHost) int {
		return cmp.Or(cmp.Compare(y.at, x.at), cmp.Compare(t.names[x.name], t.names[y.name]))
	})
	out := []string{}
	for _, h := range hs {
		if len(out) == n {
			break
		}
		if inWindow(h.at, ref, window) {
			out = append(out, t.names[h.name])
		}
	}
	return out
}

// forget drops ip (after a block or an unblock).
func (t *sweepTracker) forget(ip netip.Addr) {
	delete(t.m, ip.WithZone("").Unmap())
}

// dropSingles drops the addresses with at most one host inside the window before now: they can neither be reported
// nor reach a threshold yet (a full table keeps the room for addresses that requested several hosts).
func (t *sweepTracker) dropSingles(now time.Time, window time.Duration) {
	ref := unixSec(now)
	for ip, a := range t.m {
		if a.count(ref, window) <= 1 {
			delete(t.m, ip)
		}
	}
}

// sweep drops hosts outside the window before now and addresses without hosts; once the name table is half full and
// at least half of its names are unused, it is rebuilt from the names still in use.
func (t *sweepTracker) sweep(now time.Time, window time.Duration) {
	ref := unixSec(now)
	for ip, a := range t.m {
		if !inWindow(a.last, ref, window) {
			delete(t.m, ip)
			continue
		}
		a.hosts = slices.DeleteFunc(a.hosts, func(h sweepHost) bool { return !inWindow(h.at, ref, window) })
	}
	if len(t.names) < maxSweepNames/2 {
		return
	}
	used, n := make([]bool, len(t.names)), 0
	for _, a := range t.m {
		for _, h := range a.hosts {
			if !used[h.name] {
				used[h.name] = true
				n++
			}
		}
	}
	if n*2 > len(t.names) {
		return
	}
	ids, names := map[string]uint32{}, []string{}
	for _, a := range t.m {
		for i, h := range a.hosts {
			name := t.names[h.name]
			id, ok := ids[name]
			if !ok {
				id = uint32(len(names))
				names = append(names, name)
				ids[name] = id
			}
			a.hosts[i].name = id
		}
	}
	t.ids, t.names = ids, names
}

// SweepReport are the hosts one address requested inside the host sweep window, as an instance reports them to the
// fleet controller.
type SweepReport struct {
	IP    string      `json:"ip"`
	Hosts []SweepHost `json:"hosts"`
}

// SweepHost is one host of a SweepReport: its name (lowercased domain or wildcard pattern) and the age of its last
// request at send time (so the clocks of instance and controller may differ).
type SweepHost struct {
	Name  string `json:"n"`
	AgeMS int64  `json:"a"`
}

// hostIdent maps the hosts whose requests count for the host sweep under another identity than the request domain:
// host ID → the host's wildcard pattern (every subdomain counts as one host), or sweepIdentSkip for the admin host.
func hostIdent(st hosts.State) map[string]string {
	m := map[string]string{}
	for _, h := range st.Hosts {
		if h.Kind == hosts.KindAdmin {
			m[h.ID] = sweepIdentSkip
			continue
		}
		for _, d := range h.Domains {
			if strings.HasPrefix(d, "*.") {
				m[h.ID] = strings.ToLower(d)
				break
			}
		}
	}
	return m
}

// sweepName returns the host identity of r for the host sweep; "" = the request does not count (default server,
// admin host, a 444 of a block check).
func (c *config) sweepName(r *analytics.Request) string {
	if r.HostID == "" || r.Status == 444 || analytics.RefusedByBlock(r.Blocked) || !c.eff.HostSweep.Enabled {
		return ""
	}
	if v, ok := c.ident[r.HostID]; ok {
		if v == sweepIdentSkip {
			return ""
		}
		return v
	}
	if r.Domain == "" {
		return ""
	}
	return strings.ToLower(r.Domain)
}

// sweepSuspect returns the Suspect of a host sweep of ip: up to 5 host names as patterns.
func (t *sweepTracker) sweepSuspect(ip netip.Addr, distinct int, at time.Time, window time.Duration) Suspect {
	ip = ip.WithZone("").Unmap()
	sus := Suspect{IP: ip, Hits: distinct, Patterns: []string{}, HostIDs: []string{}, LastHit: at, Rule: RuleHostSweep}
	if a := t.m[ip]; a != nil {
		sus.Patterns = t.hostNames(a, a.last, window, maxSuspectPatterns)
	}
	return sus
}

// sweepWindow is the host sweep window of the settings.
func sweepWindow(set Settings) time.Duration {
	return time.Duration(clampWindow(set.HostSweep.WindowMinutes)) * time.Minute
}

// TakeSweep returns up to limit addresses whose hosts changed since their last report (dirty) and that requested at
// least 2 hosts inside the window, the longest dirty first, and marks them reported. Addresses of the never-block set
// are dropped instead.
func (s *Service) TakeSweep(limit int) []SweepReport {
	c := s.cfg.Load()
	if limit <= 0 || !c.eff.Enabled || !c.eff.HostSweep.Enabled {
		return nil
	}
	window := sweepWindow(c.eff)
	now := s.now()
	ref := unixSec(now)
	type cand struct {
		ip netip.Addr
		a  *sweepAddr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []cand
	for ip, a := range s.sw.m {
		if !a.dirty || a.count(ref, window) < 2 {
			continue
		}
		if c.allow.contains(ip) {
			delete(s.sw.m, ip)
			continue
		}
		list = append(list, cand{ip, a})
	}
	slices.SortFunc(list, func(x, y cand) int { return cmp.Or(cmp.Compare(x.a.dirtyAt, y.a.dirtyAt), x.ip.Compare(y.ip)) })
	if len(list) > limit {
		list = list[:limit]
	}
	out := make([]SweepReport, 0, len(list))
	for _, e := range list {
		r := SweepReport{IP: e.ip.String(), Hosts: make([]SweepHost, 0, len(e.a.hosts))}
		for i := range e.a.hosts {
			h := &e.a.hosts[i]
			if !inWindow(h.at, ref, window) {
				continue
			}
			h.sent = h.at
			r.Hosts = append(r.Hosts, SweepHost{Name: s.sw.names[h.name], AgeMS: max(now.UnixMilli()-int64(h.at)*1000, 0)})
		}
		e.a.dirty = false
		out = append(out, r)
	}
	return out
}

// ObserveFleetSweep adds the sweep reports of the fleet's instances, received at received, to the union tracker
// (names are the reported names, a request is at received − its age, never later than received). An address whose
// union reaches the host sweep threshold is queued with rule host_sweep and flagged Fleet (a fleet block; without a
// fleet blocker it is blocked here). Addresses of the never-block set and invalid addresses are skipped.
func (s *Service) ObserveFleetSweep(reports []SweepReport, received time.Time) {
	c := s.cfg.Load()
	if !c.eff.Enabled || !c.eff.HostSweep.Enabled {
		return
	}
	window, threshold := sweepWindow(c.eff), c.eff.HostSweep.Hosts
	full := false
	for _, r := range reports {
		ip, err := netip.ParseAddr(r.IP)
		if err != nil {
			continue
		}
		ip = ip.WithZone("").Unmap()
		if c.allow.contains(ip) {
			continue
		}
		s.mu.Lock()
		if s.coveredLocked(ip) {
			s.mu.Unlock()
			continue
		}
		var (
			distinct int
			last     time.Time
		)
		for _, h := range r.Hosts[:min(len(r.Hosts), maxSweepHostsAddr)] {
			if h.Name == "" || len(h.Name) > 253 {
				continue
			}
			// an age beyond a day is outside every window (and would overflow the duration)
			at := received.Add(-time.Duration(min(max(h.AgeMS, 0), maxSweepAgeMS)) * time.Millisecond)
			n, _ := s.fleetSw.observe(ip, strings.ToLower(h.Name), at, window, threshold)
			if s.fleetSw.m[ip] == nil {
				break // refused (full table): the other hosts of the report would be refused too
			}
			if n > distinct {
				distinct = n
			}
			if at.After(last) {
				last = at
			}
		}
		if _, queued := s.queued[ip]; distinct >= threshold && !queued {
			sus := s.fleetSw.sweepSuspect(ip, distinct, last, window)
			sus.Fleet = true
			select {
			case s.queue <- sus:
				s.queued[ip] = struct{}{}
				s.stats.add(RuleHostSweep, received)
			default:
				full = true
			}
		}
		s.mu.Unlock()
	}
	if full && s.once(&s.lastQueueWarn, time.Minute) {
		s.log.Warn("scanner: the block queue is full; blocks are delayed")
	}
}

// FleetBlockRequest is the fleet block of a union host sweep: the address (or its /64), the rule, up to 5 host names
// and the end (the controller's block_minutes with its escalation).
type FleetBlockRequest struct {
	Target   string
	Rule     string
	Patterns []string
	Until    time.Time
}

// FleetBlocker makes a fleet block (the fleet service of a controller). An active fleet block of the target is no
// error; a target the controller never blocks is ErrNotBlockable; any other error (another role, the fleet block list
// is full) makes the scanner block the address here.
type FleetBlocker interface {
	CreateFleetBlock(ctx context.Context, actor authz.Principal, in FleetBlockRequest) error
}

// fleetSweepActor makes the fleet blocks of the union host sweep (audit, created_by).
var fleetSweepActor = authz.Principal{Kind: authz.PrincipalSystem, Label: "fleet rules"}

// SetFleetBlocker sets the blocker of the union host sweep (ObserveFleetSweep): an address whose union reaches the
// threshold becomes a fleet block through it. nil = such addresses are blocked here. It is called on the Run goroutine
// without a scanner lock held (the fleet applies its copy here through ApplyFleetBlocks).
func (s *Service) SetFleetBlocker(fb FleetBlocker) {
	if fb == nil {
		s.fleetBlocker.Store(nil)
		return
	}
	s.fleetBlocker.Store(&fb)
}

// fleetBlock makes the fleet block of a union host sweep suspect; when the blocker fails, the address is blocked here.
func (s *Service) fleetBlock(ctx context.Context, sus Suspect, fb FleetBlocker, req FleetBlockRequest) {
	err := fb.CreateFleetBlock(ctx, fleetSweepActor, req)
	if err == nil || errors.Is(err, ErrNotBlockable) || ctx.Err() != nil {
		s.mu.Lock()
		delete(s.queued, sus.IP)
		s.forgetLocked(sus.IP)
		s.mu.Unlock()
		return
	}
	s.logError("scanner: the fleet block of a host sweep failed; blocking the address here", err)
	sus.Fleet = false
	s.autoBlockLocked(ctx, sus)
}
