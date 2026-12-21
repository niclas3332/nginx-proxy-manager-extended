package dnsmgmt

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

// MaxHostRecords is the most records one host sync takes.
const MaxHostRecords = 100

// MaxSyncChanges is the most record changes (create, update, delete) one host sync makes. Marker rewrites that
// change only the comment do not count (they never change where a name points); they are bounded by MaxHostRecords
// (one per wanted record).
const MaxSyncChanges = 50

// Actions of a host sync.
const (
	ActionCreate    = "create"
	ActionUpdate    = "update"
	ActionUnchanged = "unchanged"
	ActionDelete    = "delete"
	ActionSkip      = "skip"
	// ActionKeep: a record of the host that is no longer wanted stays, because the caller may not delete records.
	ActionKeep = "keep"
)

// Reasons of a skipped host record.
const (
	ReasonNoZone    = "no_zone"            // no zone of a credential used for DNS management holds the domain
	ReasonTunnel    = "tunnel"             // the name is served by a Cloudflare Tunnel
	ReasonForeign   = "foreign"            // a record this installation does not keep is in the way (also another installation's host record; send replace to update it)
	ReasonOtherHost = "other_host"         // the record of another host of this installation is in the way (send replace to take it over)
	ReasonNoDelete  = "delete_not_allowed" // keep: the caller may not delete DNS records (certs:delete)
	// ReasonPointsAlready (unchanged): a record this installation does not keep, at the name or a wildcard one level
	// up, already points to the private address the host wants; npme leaves it as it is.
	ReasonPointsAlready = "points_already"
)

// NoteProxyOff: the record's Cloudflare proxy is off because the record points to a private address (or the host is
// only for private networks): Cloudflare cannot reach a LAN address.
const NoteProxyOff = "proxy_off_private"

// HostRecordInput is one wanted record of a host: the domain points at Content (an IPv4 address = A record, an IPv6
// address = AAAA record). Replace lets the sync update a record npme did not create (it becomes npme's). KeepProxied
// keeps Cloudflare's proxy setting of the record that is there (a new record gets Proxied). NoProxy turns the proxy
// off whatever Proxied and KeepProxied say (a host only for private networks); a private Content does the same.
type HostRecordInput struct {
	Domain, Content  string
	Proxied, Replace bool
	KeepProxied      bool
	NoProxy          bool
}

// HostSync is the wanted DNS state of a host of this installation; the record comment is
// "npme:<installation id>:<host id>" with this installation's ID (in a fleet each instance keeps the records of its
// own hosts: the controller runs a sync for an instance on that instance, never with its own ID). Prune deletes the
// host's records that are no longer wanted. DenyDelete is set for a caller who may not delete DNS records: Prune keeps
// the stale records (action keep) and Replace is ignored (the record in the way is skipped), because taking over a
// record removes the one that was there.
type HostSync struct {
	HostID     string
	Records    []HostRecordInput
	Prune      bool
	DenyDelete bool
}

// HostChange is what the sync does (or did) for one record.
type HostChange struct {
	Domain    string
	Type      string
	Action    string
	Reason    string    // skip, keep and unchanged (points_already)
	Note      string    // NoteProxyOff or ""
	Zone      *ZoneInfo // nil: no zone
	Record    Record    // the record after the change, the deleted one, or the one in the way (skip)
	Conflicts []Record  // records in the way (skip) or left next to the replaced one (update with replace)
}

func validRef(s string) bool {
	if s == "" || len(s) > 36 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// wildcardOf is the wildcard name one level above domain ("*.example.com" for "app.example.com"); "" for a wildcard
// domain or a name without a parent.
func wildcardOf(domain string) string {
	if strings.HasPrefix(domain, "*.") {
		return ""
	}
	i := strings.IndexByte(domain, '.')
	if i <= 0 || !strings.Contains(domain[i+1:], ".") {
		return ""
	}
	return "*" + domain[i:]
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// sameAddr reports whether two record contents are the same address.
func sameAddr(a, b string) bool {
	x, err1 := netip.ParseAddr(strings.TrimSpace(a))
	y, err2 := netip.ParseAddr(strings.TrimSpace(b))
	return err1 == nil && err2 == nil && x.WithZone("").Unmap() == y.WithZone("").Unmap()
}

// hostOwns reports whether r is a record this installation keeps for the host (r must be marked: Host).
func hostOwns(r Record, hostID string) bool {
	return hostID != "" && r.Host == hostID
}

type step struct {
	ch      HostChange
	z       linkedZone
	next    Record
	take    bool // the comment is set (replace, or a legacy marker rewritten)
	replace bool // replace: the record becomes this host's
	rewrite bool // a legacy marker of the host becomes this installation's
	comment bool // only the comment changes (a legacy marker rewritten): PATCH of the comment
}

// SyncHost makes the records of a host match in: it creates missing records, updates the host's records (content,
// proxied) and, with Prune, deletes the host's records for domains it no longer has. A record of the host with a
// legacy marker (npme:local:<host>, the host is one of this installation's) is the host's record; its marker is
// rewritten to this installation's (action update; only the comment changes when nothing else does). It never
// changes a tunnel record, and a record this installation does not keep (also another installation's host record)
// or another host's record only with Replace. A dry run (also without host ID or contents) only plans; the plan of a
// real run is made on fresh records. The caller makes sure the host is one of this installation's.
func (s *Service) SyncHost(ctx context.Context, a Actor, in HostSync, dryRun bool) ([]HostChange, error) {
	if in.HostID != "" && !validRef(in.HostID) {
		return nil, invalid("host_id", "must be a host ID")
	}
	if in.HostID == "" && !dryRun {
		return nil, invalid("host_id", "is required")
	}
	if len(in.Records) > MaxHostRecords {
		return nil, invalid("records", "at most %d records", MaxHostRecords)
	}
	v, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	if !dryRun {
		for _, z := range v.zones {
			s.changed(z.ID)
		}
	}
	all, zerrs, err := s.collect(ctx, v.zones)
	if err != nil {
		return nil, err
	}
	if err := s.markAll(ctx, all); err != nil {
		return nil, err
	}
	install, err := s.InstallationID(ctx)
	if err != nil {
		return nil, err
	}
	failed := map[string]string{}
	for _, e := range zerrs {
		failed[e.Zone.ID] = e.Error
	}
	byZone := map[string][]Record{}
	for _, r := range all {
		byZone[r.Zone.ID] = append(byZone[r.Zone.ID], r.Record)
	}

	var steps []step
	rewrites := 0               // comment-only marker rewrites
	wanted := map[string]bool{} // name + "\x00" + type
	for i, it := range in.Records {
		field := fmt.Sprintf("records[%d]", i)
		domain := normName(it.Domain)
		if !validName(domain, true) {
			return nil, invalid(field+".domain", "must be a domain name")
		}
		typ := ""
		content := strings.TrimSpace(it.Content)
		if content != "" {
			ad, err := netip.ParseAddr(content)
			if err != nil || ad.Zone() != "" || ad.Is4In6() {
				return nil, invalid(field+".content", "must be an IPv4 or IPv6 address")
			}
			content, typ = ad.String(), "A"
			if ad.Is6() {
				typ = "AAAA"
			}
		} else if !dryRun {
			return nil, invalid(field+".content", "is required")
		} else {
			typ = "A"
		}
		ch := HostChange{Domain: domain, Type: typ}
		private := false
		if content != "" {
			ad := netip.MustParseAddr(content)
			private = !ad.IsGlobalUnicast() || ad.IsPrivate() || cgnat.Contains(ad)
		}
		if it.NoProxy || private {
			// Cloudflare cannot reach a LAN address: never proxied, also when the record that is there is
			it.Proxied, it.KeepProxied = false, false
			ch.Note = NoteProxyOff
		}
		z, ok := v.forName(domain)
		if !ok {
			ch.Action, ch.Reason = ActionSkip, ReasonNoZone
			steps = append(steps, step{ch: ch})
			continue
		}
		zi := z.ZoneInfo
		ch.Zone = &zi
		if msg, bad := failed[z.ID]; bad {
			return nil, &ProviderError{Msg: "zone " + z.Name + ": " + msg}
		}
		wanted[domain+"\x00"+typ] = true
		var at []Record
		for _, r := range byZone[z.ID] {
			if normName(r.Name) == domain && proxiable[strings.ToUpper(r.Type)] {
				at = append(at, r)
			}
		}
		var own *Record
		var blockers []Record
		tunnel := false
		for i := range at {
			r := at[i]
			switch {
			case r.Tunnel():
				tunnel = true
				blockers = append([]Record{r}, blockers...)
			case hostOwns(r, in.HostID) && strings.EqualFold(r.Type, typ):
				if own == nil {
					own = &at[i]
				}
			case hostOwns(r, in.HostID):
				// the host's record of the other address family
			case strings.EqualFold(r.Type, typ) || strings.EqualFold(r.Type, "CNAME"):
				blockers = append(blockers, r)
			}
		}
		if private && own == nil && !tunnel && !it.Replace {
			// a record npme does not keep already points to the private address: leave it (exact name, else a wildcard
			// one level up when nothing is at the name)
			var same *Record
			for i := range blockers {
				if strings.EqualFold(blockers[i].Type, typ) && sameAddr(blockers[i].Content, content) && !blockers[i].Proxied {
					same = &blockers[i]
					break
				}
			}
			if same == nil && len(blockers) == 0 {
				if wc := wildcardOf(domain); wc != "" {
					for i, r := range byZone[z.ID] {
						if normName(r.Name) == wc && strings.EqualFold(r.Type, typ) && sameAddr(r.Content, content) && !r.Proxied {
							same = &byZone[z.ID][i]
							break
						}
					}
				}
			}
			if same != nil {
				ch.Action, ch.Reason, ch.Record = ActionUnchanged, ReasonPointsAlready, *same
				steps = append(steps, step{ch: ch})
				continue
			}
		}
		if !tunnel && own == nil && len(blockers) == 0 && !it.Replace {
			// a wildcard tunnel record one level up serves the name: a record here would take it from the tunnel
			if wc := wildcardOf(domain); wc != "" {
				for _, r := range byZone[z.ID] {
					if normName(r.Name) == wc && r.Tunnel() {
						tunnel = true
						blockers = []Record{r}
						break
					}
				}
			}
		}
		next := Record{Type: typ, Name: domain, Content: content, TTL: 1, Proxied: it.Proxied,
			Comment: HostComment(install, in.HostID), Mine: true, Host: in.HostID}
		switch {
		case tunnel:
			ch.Action, ch.Reason, ch.Record, ch.Conflicts = ActionSkip, ReasonTunnel, blockers[0], blockers
			steps = append(steps, step{ch: ch})
		case own != nil:
			upd := *own
			if content != "" {
				upd.Content = content
			}
			if !it.KeepProxied {
				upd.Proxied = it.Proxied
			}
			same := upd.Content == own.Content && upd.Proxied == own.Proxied
			rewrite := own.Comment != next.Comment // an earlier marker becomes this installation's
			if same && rewrite {
				rewrites++
			}
			if rewrite {
				upd.Comment = next.Comment
			}
			if same && !rewrite {
				ch.Action, ch.Record = ActionUnchanged, *own
			} else {
				ch.Action, ch.Record = ActionUpdate, upd
			}
			steps = append(steps, step{ch: ch, z: z, next: upd, take: rewrite, rewrite: rewrite, comment: same && rewrite})
		case len(blockers) == 0:
			ch.Action, ch.Record = ActionCreate, next
			steps = append(steps, step{ch: ch, z: z, next: next})
		case it.Replace && !in.DenyDelete:
			upd := blockers[0]
			upd.Type, upd.Content, upd.TTL, upd.Comment = typ, content, 1, next.Comment
			upd.Mine, upd.Host = true, in.HostID
			if !it.KeepProxied {
				upd.Proxied = it.Proxied
			}
			if upd.Content == "" {
				upd.Content = blockers[0].Content
			}
			ch.Action, ch.Record, ch.Conflicts = ActionUpdate, upd, blockers[1:]
			steps = append(steps, step{ch: ch, z: z, next: upd, take: true, replace: true})
		default:
			ch.Action, ch.Record, ch.Conflicts = ActionSkip, blockers[0], blockers
			ch.Reason = ReasonForeign
			if blockers[0].Host != "" {
				ch.Reason = ReasonOtherHost
			}
			steps = append(steps, step{ch: ch})
		}
	}
	if in.Prune && in.HostID != "" {
		zones := map[string]linkedZone{}
		for _, z := range v.zones {
			zones[z.ID] = z
		}
		for _, r := range all {
			if !hostOwns(r.Record, in.HostID) || r.Tunnel() || wanted[normName(r.Name)+"\x00"+strings.ToUpper(r.Type)] {
				continue
			}
			zi := r.Zone
			ch := HostChange{Domain: normName(r.Name), Type: r.Type, Action: ActionDelete, Zone: &zi, Record: r.Record}
			if in.DenyDelete {
				ch.Action, ch.Reason = ActionKeep, ReasonNoDelete
			}
			steps = append(steps, step{ch: ch, z: zones[r.Zone.ID]})
		}
	}

	out := make([]HostChange, len(steps))
	writes := 0
	for i, st := range steps {
		out[i] = st.ch
		switch {
		case st.comment:
		case st.ch.Action == ActionCreate, st.ch.Action == ActionUpdate, st.ch.Action == ActionDelete:
			writes++
		}
	}
	if writes > MaxSyncChanges {
		return nil, ErrTooManyChanges
	}
	if dryRun || writes+rewrites == 0 {
		return out, nil
	}
	// the limits count operations: one sync is one, however many records it changes
	if !s.takeFor(a, 1) {
		return nil, ErrRateLimited
	}
	for i, st := range steps {
		var res Record
		var err error
		switch st.ch.Action {
		case ActionCreate:
			res, err = st.z.p.CreateRecord(ctx, st.z.ID, st.next)
		case ActionUpdate:
			if st.comment {
				res, err = st.z.p.SetComment(ctx, st.z.ID, st.next.ID, st.next.Comment)
			} else {
				res, err = st.z.p.UpdateRecord(ctx, st.z.ID, st.next, st.take)
			}
		case ActionDelete:
			res, err = st.ch.Record, st.z.p.DeleteRecord(ctx, st.z.ID, st.ch.Record.ID)
		default:
			continue
		}
		s.changed(st.z.ID)
		if err != nil {
			perr := s.providerError(ctx, st.z.CredentialID, err)
			if pe, ok := perr.(*ProviderError); ok {
				return out[:i], &ProviderError{Msg: st.ch.Domain + ": " + pe.Msg}
			}
			return out[:i], perr
		}
		if st.ch.Action != ActionDelete {
			res.Mine, res.Host = true, in.HostID
		}
		out[i].Record = res
		action := map[string]string{ActionCreate: "dns_record.created", ActionUpdate: "dns_record.updated", ActionDelete: "dns_record.deleted"}[st.ch.Action]
		d := details(st.z, res)
		d["host_id"] = in.HostID
		if st.replace {
			d["replaced"] = true
		}
		if st.rewrite {
			d["marker_rewritten"] = true
		}
		s.record(ctx, a, action, "dns_record", res.ID, d)
	}
	return out, nil
}

// HostRecords returns the records this installation keeps for the host in every zone (its marker, or a legacy
// marker while the host is one of its hosts), and the zones whose records failed.
func (s *Service) HostRecords(ctx context.Context, hostID string) ([]ZoneRecord, []ZoneError, error) {
	if !validRef(hostID) {
		return nil, nil, invalid("host_id", "must be a host ID")
	}
	all, errs, err := s.Records(ctx, "")
	if err != nil {
		return nil, nil, err
	}
	var out []ZoneRecord
	for _, r := range all {
		if hostOwns(r.Record, hostID) && !r.Tunnel() {
			out = append(out, r)
		}
	}
	return out, errs, nil
}

// DeleteHostRecords deletes every record this installation keeps for the host (only records with its marker for the
// host; never other records, never another installation's). deleted says the same request has just deleted the host:
// its legacy records (npme:local:<host>) still count as this installation's. A dry run lists them.
func (s *Service) DeleteHostRecords(ctx context.Context, a Actor, hostID string, deleted, dryRun bool) ([]ZoneRecord, error) {
	if !validRef(hostID) {
		return nil, invalid("host_id", "must be a host ID")
	}
	v, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	if !dryRun {
		for _, z := range v.zones {
			s.changed(z.ID)
		}
	}
	all, zerrs, err := s.collect(ctx, v.zones)
	if err != nil {
		return nil, err
	}
	if len(zerrs) > 0 {
		return nil, &ProviderError{Msg: "zone " + zerrs[0].Zone.Name + ": " + zerrs[0].Error}
	}
	var extra []string
	if deleted {
		extra = []string{hostID}
	}
	if err := s.markAll(ctx, all, extra...); err != nil {
		return nil, err
	}
	var del []ZoneRecord
	for _, r := range all {
		if hostOwns(r.Record, hostID) && !r.Tunnel() {
			del = append(del, r)
		}
	}
	if dryRun || len(del) == 0 {
		return del, nil
	}
	if !s.takeFor(a, 1) {
		return nil, ErrRateLimited
	}
	for i, r := range del {
		z, _ := v.byID(r.Zone.ID)
		err := z.p.DeleteRecord(ctx, z.ID, r.ID)
		s.changed(z.ID)
		if err != nil {
			perr := s.providerError(ctx, z.CredentialID, err)
			if pe, ok := perr.(*ProviderError); ok {
				return del[:i], &ProviderError{Msg: r.Name + ": " + pe.Msg}
			}
			return del[:i], perr
		}
		d := details(z, r.Record)
		d["host_id"] = hostID
		s.record(ctx, a, "dns_record.deleted", "dns_record", r.ID, d)
	}
	return del, nil
}
