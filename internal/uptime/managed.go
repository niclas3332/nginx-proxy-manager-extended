package uptime

import (
	"context"
	"database/sql"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const passiveSuffix = " (traffic)"

func managedKey(hostID, managed string) string { return hostID + "/" + managed }

// desiredManaged returns the default checks the hosts qualify for (Ruling 6): an http and a passive check per proxy
// host, a tcp check per stream host with protocol tcp or both. Each one is a new monitor with the defaults and the
// derived fields of Ruling 7; the settings decide in reconcile whether a missing one is created.
func desiredManaged(st hosts.State) []Monitor {
	var out []Monitor
	for _, h := range st.Hosts {
		switch {
		case h.Kind == hosts.KindProxy && h.Proxy != nil:
			m := DefaultMonitor(TypeHTTP)
			m.Managed = "http"
			m.HTTP.ExpectedStatus = "100-499"
			derive(&m, h)
			out = append(out, m)
			p := DefaultMonitor(TypePassive)
			p.Managed = "passive"
			derive(&p, h)
			out = append(out, p)
		case h.Kind == hosts.KindStream && h.Stream != nil && (h.Stream.Protocol == "tcp" || h.Stream.Protocol == "both"):
			m := DefaultMonitor(TypeTCP)
			m.Managed = "tcp"
			derive(&m, h)
			out = append(out, m)
		}
	}
	return out
}

// derive sets the fields of a managed monitor that follow its host (Ruling 7).
func derive(m *Monitor, h hosts.Host) {
	m.HostID = h.ID
	m.Name = h.Name
	switch m.Managed {
	case "http":
		m.HTTP.URL = h.Proxy.Scheme + "://" + net.JoinHostPort(h.Proxy.Host, strconv.Itoa(h.Proxy.Port)) + "/"
		m.HTTP.HostHeader = hostHeader(h.Domains)
		m.HTTP.VerifyTLS, m.HTTP.FollowRedirects = false, false
	case "passive":
		name := h.Name
		if limit := maxNameRunes - utf8.RuneCountInString(passiveSuffix); utf8.RuneCountInString(name) > limit {
			name = strings.TrimRight(string([]rune(name)[:limit]), " ")
		}
		m.Name = name + passiveSuffix
	case "tcp":
		m.TCP.Host, m.TCP.Port = h.Stream.Host, h.Stream.ForwardPort
	}
}

// hostHeader is the first domain without a wildcard, else the first wildcard without "*.".
func hostHeader(domains []string) string {
	for _, d := range domains {
		if !strings.HasPrefix(d, "*.") {
			return d
		}
	}
	if len(domains) > 0 {
		return strings.TrimPrefix(domains[0], "*.")
	}
	return ""
}

// copyDerived copies the fields that follow the host from src to dst (both managed monitors of the same check).
func copyDerived(dst *Monitor, src Monitor) {
	dst.Name, dst.HostID, dst.Type, dst.Managed = src.Name, src.HostID, src.Type, src.Managed
	switch {
	case src.HTTP != nil && dst.HTTP != nil:
		dst.HTTP.URL, dst.HTTP.HostHeader = src.HTTP.URL, src.HTTP.HostHeader
		dst.HTTP.VerifyTLS, dst.HTTP.FollowRedirects = src.HTTP.VerifyTLS, src.HTTP.FollowRedirects
	case src.TCP != nil && dst.TCP != nil:
		dst.TCP.Host, dst.TCP.Port = src.TCP.Host, src.TCP.Port
	}
}

// derivedDiff returns the first field that follows the host and differs between a and b ("" when none).
func derivedDiff(a, b Monitor) string {
	switch {
	case a.Type != b.Type:
		return "type"
	case a.HostID != b.HostID:
		return "host_id"
	case a.Name != b.Name:
		return "name"
	}
	if a.HTTP != nil && b.HTTP != nil {
		switch {
		case a.HTTP.URL != b.HTTP.URL:
			return "http.url"
		case a.HTTP.HostHeader != b.HTTP.HostHeader:
			return "http.host_header"
		case a.HTTP.VerifyTLS != b.HTTP.VerifyTLS:
			return "http.verify_tls"
		case a.HTTP.FollowRedirects != b.HTTP.FollowRedirects:
			return "http.follow_redirects"
		}
	}
	if a.TCP != nil && b.TCP != nil {
		switch {
		case a.TCP.Host != b.TCP.Host:
			return "tcp.host"
		case a.TCP.Port != b.TCP.Port:
			return "tcp.port"
		}
	}
	return ""
}

// createAllowed reports whether the settings allow creating a missing default check.
func createAllowed(managed string, set Settings) bool {
	if managed == "passive" {
		return set.DefaultPassive
	}
	return set.DefaultChecks
}

// reconcile makes the managed monitors follow the hosts (Rulings 6 and 7): it creates missing ones the settings
// allow, updates the derived fields (the ID and the editable fields stay), deletes those of hosts that are gone or
// no longer qualify (with results, rollups and incidents), clears the host of user monitors whose host is gone
// (except traffic checks), turns status pages whose host is gone or no longer of
// kind status into drafts, and pauses the managed monitors of disabled hosts. Nothing of this is audited.
func (s *Service) reconcile(ctx context.Context, st hosts.State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reconcileLocked(ctx, st)
}

// reconcileLocked is reconcile with s.mu held. The tracker gets the host IDs first, also when the reconcile fails.
func (s *Service) reconcileLocked(ctx context.Context, st hosts.State) error {
	s.tracker.SetHosts(hostIDs(st))
	set, err := s.repo.LoadSettings(ctx)
	if err != nil {
		s.log.Warn("uptime settings are unreadable: no new default checks until they are saved again", "error", err)
		set = Settings{}
	}

	qualifies := map[string]bool{}
	desired := map[string]Monitor{}
	var order []string
	for _, d := range desiredManaged(st) {
		k := managedKey(d.HostID, d.Managed)
		qualifies[k] = true
		if err := d.Normalize(); err != nil {
			s.log.Warn("default uptime check skipped: the host target is not valid for a check", "host", d.HostID, "check", d.Managed, "error", err)
			continue
		}
		desired[k] = d
		order = append(order, k)
	}
	kinds := map[string]hosts.Kind{}
	disabled := map[string]bool{}
	for _, h := range st.Hosts {
		kinds[h.ID] = h.Kind
		if !h.Enabled {
			disabled[h.ID] = true
		}
	}

	var (
		upserts []Monitor
		removed []string
	)
	err = s.write(ctx, false, func(tx *sql.Tx) error {
		existing, err := s.repo.ListMonitors(ctx, tx)
		if err != nil {
			return err
		}
		have := map[string]bool{}
		for _, e := range existing {
			if e.Managed == "" {
				// A user monitor of a deleted host loses the host link (a traffic check needs its host and keeps it).
				if _, ok := kinds[e.HostID]; e.HostID == "" || ok || e.Type == TypePassive {
					continue
				}
				u := e.clone()
				u.HostID = ""
				if err := s.repo.UpdateMonitor(ctx, tx, &u); err != nil {
					return err
				}
				upserts = append(upserts, u)
				continue
			}
			k := managedKey(e.HostID, e.Managed)
			have[k] = true
			if !qualifies[k] {
				if err := s.repo.DeleteMonitor(ctx, tx, e.ID); err != nil {
					return err
				}
				removed = append(removed, e.ID)
				continue
			}
			d, ok := desired[k]
			if !ok {
				continue
			}
			u := e.clone()
			copyDerived(&u, d)
			if derivedDiff(e, u) == "" {
				continue
			}
			if err := s.repo.UpdateMonitor(ctx, tx, &u); err != nil {
				return err
			}
			upserts = append(upserts, u)
		}
		for _, k := range order {
			d := desired[k]
			if have[k] || !createAllowed(d.Managed, set) {
				continue
			}
			if err := s.repo.CreateMonitor(ctx, tx, &d); err != nil {
				return err
			}
			upserts = append(upserts, d)
		}

		pages, err := s.repo.ListStatusPages(ctx, tx)
		if err != nil {
			return err
		}
		for _, p := range pages {
			if p.HostID == "" || kinds[p.HostID] == hosts.KindStatus {
				continue
			}
			// only the host: rewriting the monitor rows would renumber them around the remote entries (fleet)
			if err := s.repo.ClearStatusPageHost(ctx, tx, p.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, id := range removed {
		s.sched.remove(id)
	}
	for _, m := range upserts {
		s.sched.upsert(m)
	}
	s.sched.setHostDisabled(disabled)
	return nil
}
