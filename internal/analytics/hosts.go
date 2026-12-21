package analytics

import (
	"slices"
	"strings"
	"sync"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// HostInfo is what the ingest needs to know about one http host.
type HostInfo struct {
	Name    string
	Domains []string // lowercased, in host order
	Privacy string   // "" = global setting
	// Restricted: the host allows only some networks or has an access list (a 403 without upstream is BlockDeny).
	Restricted bool
	// Honeypot: a honeypot host (kind honeypot): TrafficHoneypot and BlockHoneypot.
	Honeypot bool
}

// kindHoneypot is the host kind of a honeypot (fleet F6 Task 7).
const kindHoneypot hosts.Kind = "honeypot"

// Snapshot maps host IDs to their info. It is never changed after it is handed to the pipeline.
type Snapshot struct {
	Hosts map[string]HostInfo
	caps  *wildcardCap // nil: no limit on wildcard domains
}

// wildcardDomainsPerDay is the number of distinct domains a wildcard can
// produce per host and UTC day; further ones are counted under the pattern.
const wildcardDomainsPerDay = 500

// wildcardCap remembers the domains that wildcard patterns produced per host
// on the current UTC day. It is shared by all snapshots of a Service, so a
// host change does not reset it. Safe for concurrent use.
type wildcardCap struct {
	mu   sync.Mutex
	day  int64                          // start of the UTC day of seen (unix ms)
	seen map[string]map[string]struct{} // host ID → domains
}

func newWildcardCap() *wildcardCap { return &wildcardCap{seen: map[string]map[string]struct{}{}} }

// allow reports whether domain may be stored for hostID on the UTC day of ts:
// it was seen today or the host has fewer than wildcardDomainsPerDay domains
// today. A newer day starts an empty set; a late row of an older day counts
// against the current day.
func (c *wildcardCap) allow(hostID, domain string, ts int64) bool {
	day := alignDown(ts, dayMS)
	c.mu.Lock()
	defer c.mu.Unlock()
	if day > c.day {
		c.day, c.seen = day, map[string]map[string]struct{}{}
	}
	m := c.seen[hostID]
	if _, ok := m[domain]; ok {
		return true
	}
	if len(m) >= wildcardDomainsPerDay {
		return false
	}
	if m == nil {
		m = map[string]struct{}{}
		c.seen[hostID] = m
	}
	m[domain] = struct{}{}
	return true
}

// SnapshotFromState builds a snapshot of all non-stream hosts (streams are not tracked).
func SnapshotFromState(st hosts.State) *Snapshot {
	s := &Snapshot{Hosts: make(map[string]HostInfo, len(st.Hosts))}
	for _, h := range st.Hosts {
		if h.Kind == hosts.KindStream {
			continue
		}
		domains := make([]string, len(h.Domains))
		for i, d := range h.Domains {
			domains[i] = strings.ToLower(d)
		}
		s.Hosts[h.ID] = HostInfo{Name: h.Name, Domains: domains, Privacy: h.Privacy,
			Restricted: h.AccessListID != "" || (h.Network.Mode != "" && h.Network.Mode != "everyone"), Honeypot: h.Kind == kindHoneypot}
	}
	return s
}

// Domain returns the domain a request at ts (unix ms) is counted under: the lowercased host without port
// if it matches one of the host's domains (a wildcard "*.x" matches every subdomain of x), else the host's
// first domain. A wildcard produces at most 500 distinct domains per host and UTC day; further subdomains
// are counted under the wildcard pattern itself ("*.x"). An empty or unknown host ID gives "_".
func (s *Snapshot) Domain(hostID, host string, ts int64) string {
	if s == nil || hostID == "" {
		return "_"
	}
	info, ok := s.Hosts[hostID]
	if !ok || len(info.Domains) == 0 {
		return "_"
	}
	h := strings.ToLower(stripPort(host))
	if h != "" {
		if slices.Contains(info.Domains, h) {
			return h
		}
		for _, d := range info.Domains {
			if strings.HasPrefix(d, "*.") && strings.HasSuffix(h, d[1:]) && len(h) > len(d)-1 {
				// The set keeps the name as stored (cut to 256 bytes), so long host headers cannot pin much memory.
				if s.caps != nil && !s.caps.allow(hostID, clean(h, maxField), ts) {
					return d
				}
				return h
			}
		}
	}
	return info.Domains[0]
}

// Level returns the effective privacy level: the host's own level if set, else the global one.
// The default server ("") and unknown hosts use the global level.
func (s *Snapshot) Level(hostID string, global Settings) string {
	if s != nil && hostID != "" {
		if info, ok := s.Hosts[hostID]; ok && info.Privacy != "" {
			return info.Privacy
		}
	}
	return global.Privacy
}

func stripPort(host string) string {
	if strings.HasPrefix(host, "[") {
		if i := strings.IndexByte(host, ']'); i >= 0 {
			return host[:i+1]
		}
		return host
	}
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		return host[:i]
	}
	return host
}
