package analytics

import (
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// HostInfo is what the ingest needs to know about one http host.
type HostInfo struct {
	Name    string
	Domains []string // lowercased, in host order
	Privacy string   // "" = global setting
}

// Snapshot maps host IDs to their info. It is never changed after creation.
type Snapshot struct {
	Hosts map[string]HostInfo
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
		s.Hosts[h.ID] = HostInfo{Name: h.Name, Domains: domains, Privacy: h.Privacy}
	}
	return s
}

// Domain returns the domain a request is counted under: the lowercased host without port if it matches
// one of the host's domains (a wildcard "*.x" matches every subdomain of x), else the host's first domain.
// An empty or unknown host ID gives "_".
func (s *Snapshot) Domain(hostID, host string) string {
	if s == nil || hostID == "" {
		return "_"
	}
	info, ok := s.Hosts[hostID]
	if !ok || len(info.Domains) == 0 {
		return "_"
	}
	h := strings.ToLower(stripPort(host))
	if h != "" {
		for _, d := range info.Domains {
			if d == h {
				return h
			}
			if strings.HasPrefix(d, "*.") && strings.HasSuffix(h, d[1:]) && len(h) > len(d)-1 {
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
