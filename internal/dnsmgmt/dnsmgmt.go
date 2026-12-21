// Package dnsmgmt manages the DNS records of the zones that DNS credentials can reach (DNS page, host DNS records).
//
// Only Cloudflare in this version, behind Provider so other providers can follow. A credential is used only after
// the explicit opt-in "Use for DNS management" (kv hosts.dns_check, the same link the host DNS check reads). npme marks the records it creates in the
// record's comment ("npme" on the DNS page, "npme:<installation id>:<host id>" for a host; the installation ID is
// store.InstallationID) and changes other records only on an explicit request (confirm). A host record of another
// installation is never taken or pruned. Cloudflare Tunnel records (CNAME to *.cfargotunnel.com) are never changed.
package dnsmgmt

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/cfapi"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	// settingsKey is the kv key of the linked credentials (the same key as the host DNS check).
	settingsKey = "hosts.dns_check"

	// ProviderCloudflare is the only provider DNS management supports so far.
	ProviderCloudflare = "cloudflare"

	// Marker is the comment of a record created on the DNS page; host records carry Marker + ":<installation>:<host>".
	Marker = "npme"
	// LegacyInstallation is the installation part of host markers written before npme had installation IDs
	// ("npme:local:<host>"). Such a record counts as this installation's only when the host is one of its hosts; a
	// sync of that host rewrites the marker. The same holds for the IDs of restored backups
	// (store.PreviousInstallationIDs).
	LegacyInstallation = "local"
	// TunnelSuffix ends the target of a Cloudflare Tunnel record.
	TunnelSuffix = ".cfargotunnel.com"

	zoneTTL     = time.Minute
	recordTTL   = 15 * time.Second
	writeLimit  = 30 // per instance
	userLimit   = 20 // per user or root token, so one caller cannot use the whole instance budget
	writeWindow = time.Minute
	maxZones    = 200
	parallel    = 4
)

// Errors of the service.
var (
	ErrZoneNotFound   = errors.New("no zone of a DNS credential used for DNS management has this ID")
	ErrRecordNotFound = errors.New("the zone has no record with this ID")
	ErrRateLimited    = errors.New("too many DNS changes")
	ErrTooManyChanges = fmt.Errorf("one host sync changes at most %d records", MaxSyncChanges)
	ErrUnsupported    = errors.New("DNS management supports Cloudflare DNS credentials only")
)

// ProtectedError: the record may not be changed (Reason tunnel), or only with confirm (Reason foreign).
type ProtectedError struct {
	Reason string // tunnel or foreign
}

func (e *ProtectedError) Error() string {
	if e.Reason == "tunnel" {
		return "this record belongs to a Cloudflare Tunnel; npme never changes it"
	}
	return "npme did not create this record; send confirm=true to change it anyway"
}

// ProviderError is an error of the DNS provider; Msg is free of credential values.
type ProviderError struct{ Msg string }

func (e *ProviderError) Error() string { return e.Msg }

// Zone is a zone of a provider.
type Zone struct {
	ID, Name, Status string
}

// Record is a DNS record as the provider returns it.
type Record struct {
	ID, Type, Name, Content string
	Proxied, Proxiable      bool
	TTL                     int
	Comment                 string
	Tags                    []string // kept on updates (an update overwrites the whole record)
	ModifiedOn              time.Time

	// Set by the service on the records it returns. Mine: this installation keeps the record (the DNS page marker,
	// its host marker, or a legacy marker of one of its hosts); only these change without confirm. Host: the host of
	// this installation the record belongs to ("" for other records, also for another installation's host records).
	Mine bool
	Host string
}

// Tunnel reports whether the record points at a Cloudflare Tunnel.
func (r Record) Tunnel() bool {
	return strings.EqualFold(r.Type, "CNAME") && strings.HasSuffix(strings.ToLower(strings.TrimSuffix(r.Content, ".")), TunnelSuffix)
}

// Managed reports whether some npme created the record: its comment is exactly npme's marker ("npme") or a host marker
// ("npme:<installation>:<host id>") of any installation; a note that only starts with "npme:" is not. Whether this
// installation keeps it is Mine.
func (r Record) Managed() bool {
	if r.Comment == Marker {
		return true
	}
	_, h := r.Owner()
	return h != ""
}

// Owner returns the installation and host named by a host record's marker ("" for other records).
func (r Record) Owner() (installation, host string) {
	rest, ok := strings.CutPrefix(r.Comment, Marker+":")
	if !ok {
		return "", ""
	}
	installation, host, ok = strings.Cut(rest, ":")
	if !ok || !validRef(installation) || !validRef(host) {
		return "", ""
	}
	return installation, host
}

// HostComment is the marker of a record an installation keeps for a host.
func HostComment(installation, hostID string) string {
	return Marker + ":" + installation + ":" + hostID
}

// Provider manages the records of one credential.
type Provider interface {
	ListZones(ctx context.Context) ([]Zone, error)
	ListRecords(ctx context.Context, zoneID string) ([]Record, error)
	CreateRecord(ctx context.Context, zoneID string, r Record) (Record, error)
	// UpdateRecord overwrites the record with r (type, name, content, TTL, proxied, comment, tags); setComment says
	// the comment changes (r always carries the comment to keep).
	UpdateRecord(ctx context.Context, zoneID string, r Record, setComment bool) (Record, error)
	DeleteRecord(ctx context.Context, zoneID, recordID string) error
	SetProxied(ctx context.Context, zoneID, recordID string, proxied bool) (Record, error)
	// SetComment changes only the comment of a record (a legacy marker rewritten to this installation's).
	SetComment(ctx context.Context, zoneID, recordID, comment string) (Record, error)
}

// Credentials reads the DNS credentials (certs.Service).
type Credentials interface {
	ListDNSCredentials(ctx context.Context) ([]certs.DNSCredential, error)
	GetDNSCredential(ctx context.Context, id string) (certs.DNSCredential, error)
	DNSCredentialValues(ctx context.Context, id string) (map[string]string, error)
}

// Actor is who changes a record (for the audit log).
type Actor struct {
	Principal authz.Principal
	IP        string
}

// Options configure the service.
type Options struct {
	Store *store.Store
	Creds Credentials
	Audit *audit.Logger
	// NewProvider builds the provider of a credential (nil = Cloudflare through internal/cfapi).
	NewProvider func(provider string, values map[string]string) (Provider, error)
	// InstallationID names this installation in host markers ("" = read from Store, store.InstallationID).
	InstallationID string
	// HostIDs returns the IDs of this installation's hosts (HostIDsFrom); read only when an earlier marker
	// (npme:local:<host> or a restored backup's ID) is seen, so such a record counts as this installation's only for
	// one of its hosts (nil = no host is known).
	HostIDs func(ctx context.Context) (map[string]bool, error)
	Now     func() time.Time
	Log     *slog.Logger
}

// Service is the DNS management.
type Service struct {
	st          *store.Store
	creds       Credentials
	audit       *audit.Logger
	newProvider func(string, map[string]string) (Provider, error)
	now         func() time.Time
	log         *slog.Logger
	hostIDs     func(context.Context) (map[string]bool, error)

	installMu sync.Mutex
	install   string

	setMu sync.Mutex // kv dns.management read-modify-write

	mu       sync.Mutex
	zones    map[string]zoneEntry   // credential cache key → zones
	records  map[string]recordEntry // zone ID → records
	writes   []time.Time
	byUser   map[string][]time.Time // principal key → writes
	zoneGen  uint64
	writeGen map[string]uint64 // zone ID → generation, so a list started before a write is not cached after it
}

type zoneEntry struct {
	zones []Zone
	at    time.Time
}

type recordEntry struct {
	recs []Record
	at   time.Time
}

// New returns the service.
func New(o Options) *Service {
	s := &Service{st: o.Store, creds: o.Creds, audit: o.Audit, newProvider: o.NewProvider, now: o.Now, log: o.Log,
		hostIDs: o.HostIDs, install: o.InstallationID, zones: map[string]zoneEntry{}, records: map[string]recordEntry{}, writeGen: map[string]uint64{}, byUser: map[string][]time.Time{}}
	if s.newProvider == nil {
		s.newProvider = newCloudflare
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	return s
}

// InstallationID is the ID this installation writes into its host markers.
func (s *Service) InstallationID(ctx context.Context) (string, error) {
	s.installMu.Lock()
	defer s.installMu.Unlock()
	if s.install == "" {
		id, err := s.st.InstallationID(ctx)
		if err != nil {
			return "", fmt.Errorf("read the installation ID: %w", err)
		}
		s.install = id
	}
	return s.install, nil
}

// HostIDsFrom is Options.HostIDs from the host list of this installation (proxy.Service).
func HostIDsFrom(l interface {
	ListHosts(ctx context.Context) ([]hosts.Host, error)
}) func(context.Context) (map[string]bool, error) {
	return func(ctx context.Context) (map[string]bool, error) {
		list, err := l.ListHosts(ctx)
		if err != nil {
			return nil, err
		}
		ids := make(map[string]bool, len(list))
		for _, h := range list {
			ids[h.ID] = true
		}
		return ids, nil
	}
}

// owners decides which host records are this installation's.
type owners struct {
	install string
	earlier map[string]bool // "local" and the installation IDs of restored backups: taken over for its own hosts
	hosts   map[string]bool // this installation's hosts; read only when such an earlier marker is seen
}

// owners reads what the records need: the installation ID, the earlier IDs and, when a record has an earlier marker
// (legacy "local" or the ID of a restored backup), the host IDs. extra count as hosts of this installation (a host
// the same request has just deleted).
func (s *Service) owners(ctx context.Context, recs []Record, extra ...string) (owners, error) {
	id, err := s.InstallationID(ctx)
	if err != nil {
		return owners{}, err
	}
	o := owners{install: id, earlier: map[string]bool{LegacyInstallation: true}, hosts: map[string]bool{}}
	if s.st != nil {
		prev, err := s.st.PreviousInstallationIDs(ctx)
		if err != nil {
			return owners{}, fmt.Errorf("read the previous installation IDs: %w", err)
		}
		for _, p := range prev {
			if p != id {
				o.earlier[p] = true
			}
		}
	}
	for _, r := range recs {
		if inst, _ := r.Owner(); !o.earlier[inst] {
			continue
		}
		if s.hostIDs != nil {
			ids, err := s.hostIDs(ctx)
			if err != nil {
				return owners{}, fmt.Errorf("read the host IDs: %w", err)
			}
			for h := range ids {
				o.hosts[h] = true
			}
		}
		break
	}
	for _, h := range extra {
		o.hosts[h] = true
	}
	return o, nil
}

// host is the host of this installation the record belongs to: its marker names this installation, or it is an
// earlier marker (legacy or a restored backup's ID) of one of its hosts ("" otherwise).
func (o owners) host(r Record) string {
	inst, h := r.Owner()
	if h != "" && (inst == o.install || o.earlier[inst] && o.hosts[h]) {
		return h
	}
	return ""
}

// mark sets Mine and Host.
func (o owners) mark(r *Record) {
	r.Host = o.host(*r)
	r.Mine = r.Comment == Marker || r.Host != ""
}

// markAll sets Mine and Host on every record.
func (s *Service) markAll(ctx context.Context, recs []ZoneRecord, extra ...string) error {
	plain := make([]Record, len(recs))
	for i, r := range recs {
		plain[i] = r.Record
	}
	o, err := s.owners(ctx, plain, extra...)
	if err != nil {
		return err
	}
	for i := range recs {
		o.mark(&recs[i].Record)
	}
	return nil
}

// settings is kv hosts.dns_check, shared with the host DNS check (internal/api/dnscheck.go): one link per credential
// serves both the DNS check (read) and DNS management.
type settings struct {
	Credentials []string `json:"cloudflare_credential_ids"`
}

// MaxLinked is the most credentials used for DNS management (and the DNS check).
const MaxLinked = 10

func (s *Service) settings(ctx context.Context) (settings, error) {
	var st settings
	raw, ok, err := s.st.KVGet(ctx, settingsKey)
	if err != nil || !ok {
		return st, err
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		s.log.Warn("dns management: stored settings unreadable; no credential is used", "error", err)
		return settings{}, nil
	}
	return st, nil
}

// Linked returns the IDs of the credentials used for DNS management.
func (s *Service) Linked(ctx context.Context) (map[string]bool, error) {
	st, err := s.settings(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(st.Credentials))
	for _, id := range st.Credentials {
		out[id] = true
	}
	return out, nil
}

// SetLinked turns DNS management with the credential on or off. Turning it on needs a Cloudflare credential whose
// zones can be listed (checked unless dryRun). Recorded as dns_credential.dns_management_updated.
func (s *Service) SetLinked(ctx context.Context, a Actor, credID string, on, dryRun bool) error {
	cred, err := s.creds.GetDNSCredential(ctx, credID)
	if err != nil {
		return err
	}
	if on && cred.Provider != ProviderCloudflare {
		return ErrUnsupported
	}
	if on && !dryRun {
		p, err := s.provider(ctx, cred)
		if err != nil {
			return err
		}
		if _, err := p.ListZones(ctx); err != nil {
			return s.providerError(ctx, cred.ID, err)
		}
	}
	if dryRun {
		return nil
	}
	s.setMu.Lock()
	defer s.setMu.Unlock()
	st, err := s.settings(ctx)
	if err != nil {
		return err
	}
	had := slices.Contains(st.Credentials, credID)
	if had == on {
		return nil
	}
	if on {
		if len(st.Credentials) >= MaxLinked {
			return invalid("enabled", "at most %d DNS credentials can be used for DNS management", MaxLinked)
		}
		st.Credentials = append(st.Credentials, credID)
	} else {
		st.Credentials = slices.DeleteFunc(st.Credentials, func(id string) bool { return id == credID })
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := s.st.KVSet(ctx, settingsKey, string(b)); err != nil {
		return err
	}
	s.mu.Lock()
	s.zoneGen++
	s.mu.Unlock()
	s.record(ctx, a, "dns_credential.dns_management_updated", "dns_credential", credID,
		map[string]any{"name": cred.Name, "enabled": on})
	return nil
}

// ReplaceLinked replaces the linked credentials with ids (update-dns-check-settings): the same key and lock as
// SetLinked. A credential that was not linked before must be a Cloudflare credential whose zones can be listed
// (checked unless dryRun). The caller audits the change.
func (s *Service) ReplaceLinked(ctx context.Context, ids []string, dryRun bool) error {
	if len(ids) > MaxLinked {
		return invalid("cloudflare_credential_ids", "at most %d credentials", MaxLinked)
	}
	s.setMu.Lock()
	defer s.setMu.Unlock()
	st, err := s.settings(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if slices.Contains(st.Credentials, id) {
			continue
		}
		cred, err := s.creds.GetDNSCredential(ctx, id)
		if err != nil {
			return err
		}
		if cred.Provider != ProviderCloudflare {
			return ErrUnsupported
		}
		if dryRun {
			continue
		}
		p, err := s.provider(ctx, cred)
		if err != nil {
			return err
		}
		if _, err := p.ListZones(ctx); err != nil {
			return s.providerError(ctx, cred.ID, err)
		}
	}
	if dryRun {
		return nil
	}
	b, err := json.Marshal(settings{Credentials: append([]string{}, ids...)})
	if err != nil {
		return err
	}
	if err := s.st.KVSet(ctx, settingsKey, string(b)); err != nil {
		return err
	}
	s.mu.Lock()
	s.zoneGen++
	s.mu.Unlock()
	return nil
}

func (s *Service) provider(ctx context.Context, cred certs.DNSCredential) (Provider, error) {
	values, err := s.creds.DNSCredentialValues(ctx, cred.ID)
	if err != nil {
		return nil, err
	}
	p, err := s.newProvider(cred.Provider, values)
	if err != nil {
		return nil, &ProviderError{Msg: certs.Scrub(err.Error(), values)}
	}
	return p, nil
}

// providerError turns an error of a provider call into a ProviderError (scrubbed with the credential's values);
// context errors stay as they are.
func (s *Service) providerError(ctx context.Context, credID string, err error) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var pe *ProviderError
	if errors.As(err, &pe) {
		return err
	}
	msg := err.Error()
	if values, verr := s.creds.DNSCredentialValues(context.WithoutCancel(ctx), credID); verr == nil {
		msg = certs.Scrub(msg, values)
	}
	return &ProviderError{Msg: msg}
}

func (s *Service) record(ctx context.Context, a Actor, action, kind, id string, details map[string]any) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, action, kind, id, details); err != nil {
		s.log.Error("writing audit entry failed", "action", action, "error", err)
	}
}

// ---- zones ----

// ZoneInfo is a zone with the credential that reaches it.
type ZoneInfo struct {
	Zone
	CredentialID, CredentialName string
}

// CredentialState is a credential used for DNS management; Error is why its zones are missing.
type CredentialState struct {
	ID, Name, Provider string
	Error              string
}

type linkedZone struct {
	ZoneInfo
	p Provider
}

// view is the zones of every linked credential at one moment.
type view struct {
	zones []linkedZone
	creds []CredentialState
}

// load lists the zones of every linked credential (cached for a minute per credential and its values). A zone two
// credentials reach is listed once, with the first credential by name.
func (s *Service) load(ctx context.Context) (view, error) {
	linked, err := s.Linked(ctx)
	if err != nil {
		return view{}, err
	}
	var v view
	if len(linked) == 0 {
		return v, nil
	}
	all, err := s.creds.ListDNSCredentials(ctx)
	if err != nil {
		return view{}, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	seen := map[string]bool{}
	for _, c := range all {
		if !linked[c.ID] {
			continue
		}
		cs := CredentialState{ID: c.ID, Name: c.Name, Provider: c.Provider}
		if c.Provider != ProviderCloudflare {
			cs.Error = ErrUnsupported.Error()
			v.creds = append(v.creds, cs)
			continue
		}
		p, err := s.provider(ctx, c)
		if err != nil {
			cs.Error = s.providerError(ctx, c.ID, err).Error()
			v.creds = append(v.creds, cs)
			continue
		}
		zones, err := s.zonesOf(ctx, c, p)
		if err != nil {
			if ctx.Err() != nil {
				return view{}, ctx.Err()
			}
			cs.Error = s.providerError(ctx, c.ID, err).Error()
		}
		v.creds = append(v.creds, cs)
		for _, z := range zones {
			if seen[z.ID] || len(v.zones) >= maxZones {
				continue
			}
			seen[z.ID] = true
			v.zones = append(v.zones, linkedZone{ZoneInfo: ZoneInfo{Zone: z, CredentialID: c.ID, CredentialName: c.Name}, p: p})
		}
	}
	sort.Slice(v.zones, func(i, j int) bool { return v.zones[i].Name < v.zones[j].Name })
	return v, nil
}

func (s *Service) zonesOf(ctx context.Context, c certs.DNSCredential, p Provider) ([]Zone, error) {
	key := c.ID + "\x00" + fmt.Sprint(c.UpdatedAt.UnixMilli())
	s.mu.Lock()
	e, ok := s.zones[key]
	gen := s.zoneGen
	s.mu.Unlock()
	if ok && s.now().Sub(e.at) < zoneTTL {
		return e.zones, nil
	}
	zones, err := p.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if gen == s.zoneGen {
		for k := range s.zones {
			if strings.HasPrefix(k, c.ID+"\x00") {
				delete(s.zones, k)
			}
		}
		s.zones[key] = zoneEntry{zones: zones, at: s.now()}
	}
	s.mu.Unlock()
	return zones, nil
}

// Zones returns the zones of every credential used for DNS management and the state of those credentials.
func (s *Service) Zones(ctx context.Context) ([]ZoneInfo, []CredentialState, error) {
	v, err := s.load(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := make([]ZoneInfo, len(v.zones))
	for i, z := range v.zones {
		out[i] = z.ZoneInfo
	}
	return out, v.creds, nil
}

func (v view) byID(id string) (linkedZone, bool) {
	for _, z := range v.zones {
		if z.ID == id {
			return z, true
		}
	}
	return linkedZone{}, false
}

// forName is the zone of a domain: the first of its label suffixes, longest first (cfapi.ZoneCandidates), that is a
// zone, so a delegated sub-zone (dev.example.com) wins over its parent.
func (v view) forName(name string) (linkedZone, bool) {
	byName := make(map[string]linkedZone, len(v.zones))
	for _, z := range v.zones {
		byName[normName(z.Name)] = z
	}
	for _, c := range cfapi.ZoneCandidates(name) {
		if z, ok := byName[c]; ok {
			return z, true
		}
	}
	return linkedZone{}, false
}

func normName(n string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), ".")) }

// ---- records ----

// ZoneRecord is a record with its zone.
type ZoneRecord struct {
	Record
	Zone ZoneInfo
}

// ZoneError is a zone whose records could not be read.
type ZoneError struct {
	Zone  ZoneInfo
	Error string
}

func (s *Service) recordsOf(ctx context.Context, z linkedZone) ([]Record, error) {
	s.mu.Lock()
	e, ok := s.records[z.ID]
	gen := s.writeGen[z.ID]
	s.mu.Unlock()
	if ok && s.now().Sub(e.at) < recordTTL {
		return e.recs, nil
	}
	recs, err := z.p.ListRecords(ctx, z.ID)
	if err != nil {
		return nil, s.providerError(ctx, z.CredentialID, err)
	}
	s.mu.Lock()
	if s.writeGen[z.ID] == gen {
		s.records[z.ID] = recordEntry{recs: recs, at: s.now()}
	}
	s.mu.Unlock()
	return recs, nil
}

// changed drops the cached records of a zone after a write.
func (s *Service) changed(zoneID string) {
	s.mu.Lock()
	delete(s.records, zoneID)
	s.writeGen[zoneID]++
	s.mu.Unlock()
}

// Records returns the records of one zone (zoneID) or of every zone (""), and the zones whose records failed.
func (s *Service) Records(ctx context.Context, zoneID string) ([]ZoneRecord, []ZoneError, error) {
	v, err := s.load(ctx)
	if err != nil {
		return nil, nil, err
	}
	zones := v.zones
	if zoneID != "" {
		z, ok := v.byID(zoneID)
		if !ok {
			return nil, nil, ErrZoneNotFound
		}
		zones = []linkedZone{z}
	}
	recs, errs, err := s.collect(ctx, zones)
	if err != nil {
		return nil, nil, err
	}
	if err := s.markAll(ctx, recs); err != nil {
		return nil, nil, err
	}
	return recs, errs, nil
}

// collect reads the records of zones, at most 4 zones at once.
func (s *Service) collect(ctx context.Context, zones []linkedZone) ([]ZoneRecord, []ZoneError, error) {
	type res struct {
		recs []Record
		err  error
	}
	results := make([]res, len(zones))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, z := range zones {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r, err := s.recordsOf(ctx, z)
			results[i] = res{r, err}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var out []ZoneRecord
	var errs []ZoneError
	for i, z := range zones {
		if results[i].err != nil {
			errs = append(errs, ZoneError{Zone: z.ZoneInfo, Error: results[i].err.Error()})
			continue
		}
		for _, r := range results[i].recs {
			out = append(out, ZoneRecord{Record: r, Zone: z.ZoneInfo})
		}
	}
	return out, errs, nil
}

// takeFor reserves n operations for the caller (a record change, or one whole host sync or host record delete): at
// most 20 per minute per user or root token and 30 per instance; false when they do not fit (nothing is reserved).
func (s *Service) takeFor(a Actor, n int) bool {
	p := a.Principal
	key := string(p.Kind) + ":" + p.UserID + ":" + cmp.Or(p.RootTokenID, p.TokenID)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, ts := range s.byUser {
		s.byUser[k] = recent(ts, now)
		if len(s.byUser[k]) == 0 {
			delete(s.byUser, k)
		}
	}
	if len(s.byUser[key])+n > userLimit || !s.takeLocked(n, now) {
		return false
	}
	for range n {
		s.byUser[key] = append(s.byUser[key], now)
	}
	return true
}

// take reserves n writes of the 30 per minute of the instance; false when they do not fit.
func (s *Service) take(n int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.takeLocked(n, s.now())
}

func (s *Service) takeLocked(n int, now time.Time) bool {
	s.writes = recent(s.writes, now)
	if len(s.writes)+n > writeLimit {
		return false
	}
	for range n {
		s.writes = append(s.writes, now)
	}
	return true
}

// recent returns the times of ts inside the write window (in place).
func recent(ts []time.Time, now time.Time) []time.Time {
	keep := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < writeWindow {
			keep = append(keep, t)
		}
	}
	return keep
}

func invalid(field, format string, args ...any) error {
	return &hosts.ValidationError{Field: field, Reason: fmt.Sprintf(format, args...)}
}
