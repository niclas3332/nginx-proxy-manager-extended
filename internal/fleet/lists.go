package fleet

import (
	"encoding/json"
	"net/url"
	"slices"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// Entry states of the merged lists and live answers (spec §7.2).
const (
	ListOnline          = "online"
	ListOffline         = "offline"
	ListStale           = "stale"
	ListVersionMismatch = "version_mismatch"
	// ListPending: a live answer that has not come within the budget, with nothing cached (livecache.go).
	ListPending = "pending"
)

// staleAfter: a cached list of a connected instance older than this is stale (the full refresh runs every 60 s).
const staleAfter = 150 * time.Second

// ListEntry is the cached answer of one operation of one instance, with the instance's state. Body is nil when the
// caller may not see it (Error missing_scope) or nothing was fetched yet (Error not_fetched, or the code of the
// failed first fetch). Body is shared: never modify it.
type ListEntry struct {
	ID, Name, State, Error string
	FetchedAt              time.Time
	Body                   json.RawMessage
}

// ListEntries returns the cached answer of op of the selected instances (sel "all" or "" = every instance, else
// one instance ID; an unknown ID gives none), ordered by priority. It never waits on an instance: the data comes
// from memory (the controller's live state and the cache). callerScopes are the scopes the caller holds on all
// resources (authz.GlobalScopes); without any there are no entries, and a caller that lacks one of op.Scopes gets
// the entry with Error missing_scope and no body.
func (s *Service) ListEntries(op CachedOp, sel string, callerScopes []authz.Scope) []ListEntry {
	c := s.o.Controller
	if c == nil || len(callerScopes) == 0 {
		return nil
	}
	allowed := hasScopes(callerScopes, op.Scopes)
	now := s.o.Now()
	var out []ListEntry
	for _, st := range c.Status() {
		if sel != "" && sel != "all" && sel != st.ID {
			continue
		}
		e := ListEntry{ID: st.ID, Name: st.Name}
		var ce Entry
		var have bool
		if c.o.Cache != nil {
			ce, have = c.o.Cache.Get(st.ID, op.ID)
		}
		_, compatible, connected, ok := c.Lookup(st.ID)
		switch {
		case !ok || !connected:
			e.State = ListOffline
		case !compatible:
			e.State = ListVersionMismatch
		case !have || ce.Body == nil || ce.Err != "" || now.Sub(ce.FetchedAt) > staleAfter:
			e.State = ListStale
		default:
			e.State = ListOnline
		}
		switch {
		case !allowed:
			e.Error = "missing_scope"
		case !have || ce.Body == nil:
			// no answer yet; a failed first fetch keeps its code (instance_missing_scope must reach the banner)
			e.Error = "not_fetched"
			if have && ce.Err != "" {
				e.Error = ce.Err
			}
		default:
			e.Error, e.Body, e.FetchedAt = ce.Err, ce.Body, ce.FetchedAt
		}
		out = append(out, e)
	}
	return out
}

// hasScopes reports whether have holds every scope of need.
func hasScopes(have, need []authz.Scope) bool {
	for _, n := range need {
		if !slices.Contains(have, n) {
			return false
		}
	}
	return true
}

// InstanceInfo is one instance for the instance selector: its live state, whether its last known version can be
// written to from this controller, and the address of its own UI.
type InstanceInfo struct {
	InstanceStatus
	Compatible bool
	UIURL      string
}

// Instances returns every instance of this controller (none without a controller), ordered by priority. Memory only.
func (s *Service) Instances() []InstanceInfo {
	c := s.o.Controller
	if c == nil {
		return nil
	}
	list := c.Status()
	out := make([]InstanceInfo, 0, len(list))
	for _, st := range list {
		out = append(out, InstanceInfo{InstanceStatus: st, Compatible: versionCompatible(c.o.Version, st.Version), UIURL: uiURL(st.URL)})
	}
	return out
}

// uiURL is the UI address of an instance: https:// + the host of its fleet connect URL + /.
func uiURL(connect string) string {
	u, err := url.Parse(connect)
	if err != nil || u.Host == "" {
		return ""
	}
	return "https://" + u.Host + "/"
}
