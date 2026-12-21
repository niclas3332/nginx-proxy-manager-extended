package dnsmgmt

import (
	"context"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

// RecordInput is a record to create or the new state of one.
type RecordInput struct {
	Type, Name, Content string
	TTL                 int // 1 = automatic, else 60–86400
	Proxied             bool
}

// editable are the record types npme creates and changes.
var editable = map[string]bool{"A": true, "AAAA": true, "CNAME": true, "TXT": true}

// proxiable are the types Cloudflare can proxy.
var proxiable = map[string]bool{"A": true, "AAAA": true, "CNAME": true}

func validLabel(l string, first bool) bool {
	if first && l == "*" {
		return true
	}
	if l == "" || len(l) > 63 {
		return false
	}
	for _, r := range l {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func validName(n string, wildcard bool) bool {
	if n == "" || len(n) > 253 {
		return false
	}
	for i, l := range strings.Split(n, ".") {
		if !validLabel(l, wildcard && i == 0) {
			return false
		}
	}
	return true
}

// normalize checks a record input for the zone: type A, AAAA, CNAME or TXT; the name is a name in the zone ("@" or
// "" = the zone itself, a name without the zone gets it appended); proxied only for A, AAAA and CNAME.
func normalize(zone string, in RecordInput) (RecordInput, error) {
	in.Type = strings.ToUpper(strings.TrimSpace(in.Type))
	if !editable[in.Type] {
		return in, invalid("type", "must be A, AAAA, CNAME or TXT")
	}
	zone = normName(zone)
	name := normName(in.Name)
	switch {
	case name == "" || name == "@":
		name = zone
	case name != zone && !strings.HasSuffix(name, "."+zone):
		name += "." + zone
	}
	if !validName(name, true) {
		return in, invalid("name", "must be a DNS name (letters, digits, - and _, a leading * for a wildcard)")
	}
	in.Name = name
	content := strings.TrimSpace(in.Content)
	switch in.Type {
	case "A", "AAAA":
		a, err := netip.ParseAddr(content)
		if err != nil || a.Zone() != "" || a.Is4In6() || (in.Type == "A") != a.Is4() {
			if in.Type == "A" {
				return in, invalid("content", "must be an IPv4 address")
			}
			return in, invalid("content", "must be an IPv6 address")
		}
		content = a.String()
	case "CNAME":
		content = normName(content)
		if !validName(content, false) {
			return in, invalid("content", "must be a DNS name")
		}
		if content == name {
			return in, invalid("content", "must not be the record's own name")
		}
		if strings.HasSuffix(content, TunnelSuffix) {
			return in, invalid("content", "npme does not create Cloudflare Tunnel records: let cloudflared or the Cloudflare dashboard manage them")
		}
	case "TXT":
		if content == "" || len(content) > 2048 || !utf8.ValidString(content) || strings.ContainsFunc(content, unicode.IsControl) {
			return in, invalid("content", "must be 1 to 2048 characters without control characters")
		}
	}
	in.Content = content
	if in.TTL == 0 {
		in.TTL = 1
	}
	if in.TTL != 1 && (in.TTL < 60 || in.TTL > 86400) {
		return in, invalid("ttl", "must be 1 (automatic) or between 60 and 86400 seconds")
	}
	if in.Proxied && !proxiable[in.Type] {
		return in, invalid("proxied", "only A, AAAA and CNAME records can be proxied")
	}
	if in.Proxied {
		in.TTL = 1 // Cloudflare sets proxied records to automatic
	}
	return in, nil
}

// find returns the zone and the record with this ID.
// A real change reads the zone fresh (it decides on the record as it is now); a dry run uses the cached records, so
// dry runs cost no extra provider calls.
func (s *Service) find(ctx context.Context, zoneID, recordID string, dryRun bool) (linkedZone, Record, error) {
	v, err := s.load(ctx)
	if err != nil {
		return linkedZone{}, Record{}, err
	}
	z, ok := v.byID(zoneID)
	if !ok {
		return linkedZone{}, Record{}, ErrZoneNotFound
	}
	if !dryRun {
		s.changed(z.ID)
	}
	recs, err := s.recordsOf(ctx, z)
	if err != nil {
		return linkedZone{}, Record{}, err
	}
	for _, r := range recs {
		if r.ID == recordID {
			o, err := s.owners(ctx, []Record{r})
			if err != nil {
				return linkedZone{}, Record{}, err
			}
			o.mark(&r)
			return z, r, nil
		}
	}
	return linkedZone{}, Record{}, ErrRecordNotFound
}

// guard checks that a record may be changed: never a tunnel record, a record this installation does not keep (also
// another installation's host record) only with confirm, and only the types npme edits. r must be marked (Mine).
func guard(r Record, confirm bool) error {
	if r.Tunnel() {
		return &ProtectedError{Reason: "tunnel"}
	}
	if !editable[strings.ToUpper(r.Type)] {
		return invalid("type", "npme changes A, AAAA, CNAME and TXT records only; change %s records at the provider", r.Type)
	}
	if !r.Mine && !confirm {
		return &ProtectedError{Reason: "foreign"}
	}
	return nil
}

func details(z linkedZone, r Record) map[string]any {
	return map[string]any{"zone": z.Name, "name": r.Name, "type": r.Type}
}

// CreateRecord creates a record marked as npme's. dryRun checks the input only.
func (s *Service) CreateRecord(ctx context.Context, a Actor, zoneID string, in RecordInput, dryRun bool) (ZoneRecord, error) {
	v, err := s.load(ctx)
	if err != nil {
		return ZoneRecord{}, err
	}
	z, ok := v.byID(zoneID)
	if !ok {
		return ZoneRecord{}, ErrZoneNotFound
	}
	in, err = normalize(z.Name, in)
	if err != nil {
		return ZoneRecord{}, err
	}
	r := Record{Type: in.Type, Name: in.Name, Content: in.Content, TTL: in.TTL, Proxied: in.Proxied, Comment: Marker, Mine: true}
	if dryRun {
		return ZoneRecord{Record: r, Zone: z.ZoneInfo}, nil
	}
	if !s.takeFor(a, 1) {
		return ZoneRecord{}, ErrRateLimited
	}
	out, err := z.p.CreateRecord(ctx, z.ID, r)
	s.changed(z.ID)
	if err != nil {
		return ZoneRecord{}, s.providerError(ctx, z.CredentialID, err)
	}
	out.Mine = out.Comment == Marker
	s.record(ctx, a, "dns_record.created", "dns_record", out.ID, details(z, out))
	return ZoneRecord{Record: out, Zone: z.ZoneInfo}, nil
}

// UpdateRecord replaces type, name, content, TTL and proxied of a record; its comment stays. A record npme did not
// create needs confirm; a tunnel record is never changed.
func (s *Service) UpdateRecord(ctx context.Context, a Actor, zoneID, recordID string, in RecordInput, confirm, dryRun bool) (ZoneRecord, error) {
	z, cur, err := s.find(ctx, zoneID, recordID, dryRun)
	if err != nil {
		return ZoneRecord{}, err
	}
	if err := guard(cur, confirm); err != nil {
		return ZoneRecord{}, err
	}
	if in, err = normalize(z.Name, in); err != nil {
		return ZoneRecord{}, err
	}
	next := cur
	next.Type, next.Name, next.Content, next.TTL, next.Proxied = in.Type, in.Name, in.Content, in.TTL, in.Proxied
	if dryRun {
		return ZoneRecord{Record: next, Zone: z.ZoneInfo}, nil
	}
	if !s.takeFor(a, 1) {
		return ZoneRecord{}, ErrRateLimited
	}
	out, err := z.p.UpdateRecord(ctx, z.ID, next, false)
	s.changed(z.ID)
	if err != nil {
		return ZoneRecord{}, s.providerError(ctx, z.CredentialID, err)
	}
	out.Mine, out.Host = cur.Mine, cur.Host
	d := details(z, out)
	if cur.Name != out.Name || cur.Type != out.Type {
		d["before"] = map[string]any{"name": cur.Name, "type": cur.Type}
	}
	s.record(ctx, a, "dns_record.updated", "dns_record", out.ID, d)
	return ZoneRecord{Record: out, Zone: z.ZoneInfo}, nil
}

// DeleteRecord removes a record (a record npme did not create only with confirm, a tunnel record never).
func (s *Service) DeleteRecord(ctx context.Context, a Actor, zoneID, recordID string, confirm, dryRun bool) (ZoneRecord, error) {
	z, cur, err := s.find(ctx, zoneID, recordID, dryRun)
	if err != nil {
		return ZoneRecord{}, err
	}
	if err := guard(cur, confirm); err != nil {
		return ZoneRecord{}, err
	}
	if dryRun {
		return ZoneRecord{Record: cur, Zone: z.ZoneInfo}, nil
	}
	if !s.takeFor(a, 1) {
		return ZoneRecord{}, ErrRateLimited
	}
	err = z.p.DeleteRecord(ctx, z.ID, cur.ID)
	s.changed(z.ID)
	if err != nil {
		return ZoneRecord{}, s.providerError(ctx, z.CredentialID, err)
	}
	s.record(ctx, a, "dns_record.deleted", "dns_record", cur.ID, details(z, cur))
	return ZoneRecord{Record: cur, Zone: z.ZoneInfo}, nil
}

// SetProxied turns Cloudflare's proxy of an A, AAAA or CNAME record on or off (a record npme did not create only
// with confirm, a tunnel record never).
func (s *Service) SetProxied(ctx context.Context, a Actor, zoneID, recordID string, proxied, confirm, dryRun bool) (ZoneRecord, error) {
	z, cur, err := s.find(ctx, zoneID, recordID, dryRun)
	if err != nil {
		return ZoneRecord{}, err
	}
	if err := guard(cur, confirm); err != nil {
		return ZoneRecord{}, err
	}
	if !proxiable[strings.ToUpper(cur.Type)] {
		return ZoneRecord{}, invalid("proxied", "only A, AAAA and CNAME records can be proxied")
	}
	next := cur
	next.Proxied = proxied
	if dryRun || cur.Proxied == proxied {
		return ZoneRecord{Record: next, Zone: z.ZoneInfo}, nil
	}
	if !s.takeFor(a, 1) {
		return ZoneRecord{}, ErrRateLimited
	}
	out, err := z.p.SetProxied(ctx, z.ID, cur.ID, proxied)
	s.changed(z.ID)
	if err != nil {
		return ZoneRecord{}, s.providerError(ctx, z.CredentialID, err)
	}
	out.Mine, out.Host = cur.Mine, cur.Host
	d := details(z, out)
	d["proxied"] = proxied
	s.record(ctx, a, "dns_record.proxied_changed", "dns_record", out.ID, d)
	return ZoneRecord{Record: out, Zone: z.ZoneInfo}, nil
}
