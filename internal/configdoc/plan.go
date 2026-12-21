package configdoc

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

// Item statuses.
const (
	StatusNew       = "new"
	StatusUpdate    = "update"
	StatusUnchanged = "unchanged"
	StatusBlocked   = "blocked"
)

// Message severities. A blocking message sets the item status to blocked.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityBlocking = "blocking"
)

// Item kinds, in plan order.
const (
	KindNetwork       = "network"
	KindProxyProfile  = "proxy_profile"
	KindAccessList    = "access_list"
	KindDNSCredential = "dns_credential"
	KindCertificate   = "certificate"
	KindHost          = "host"
	// YAML v2 kinds (REST sections)
	KindSite                = "site"
	KindApp                 = "app"
	KindGitSource           = "git_source"
	KindUptimeMonitor       = "uptime_monitor"
	KindStatusPage          = "status_page"
	KindNotificationChannel = "notification_channel"
	KindNotificationRule    = "notification_rule"
	KindAnalyticsSegment    = "analytics_segment"
	KindSetting             = "setting"
)

// Message is one finding about an item: Severity info, warning or blocking; Code a stable snake_case identifier;
// Text short plain English without secrets.
type Message struct{ Severity, Code, Text string }

// Item is one document object and what the import does with it. ExistingID is the matched npme object (update,
// unchanged, or blocked when matched).
type Item struct {
	Kind, Name, Status, ExistingID string
	Messages                       []Message
}

func (it *Item) add(severity, code, format string, a ...any) {
	it.Messages = append(it.Messages, Message{Severity: severity, Code: code, Text: fmt.Sprintf(format, a...)})
}

func (it *Item) blocked() bool {
	return slices.ContainsFunc(it.Messages, func(m Message) bool { return m.Severity == SeverityBlocking })
}

// Plan is the import plan. Items are in the order networks, proxy profiles, access lists, DNS credentials,
// certificates, hosts, each in document order. Counts are by status; Blocked is true when any item is blocked.
type Plan struct {
	Items   []Item
	Counts  map[string]int
	Blocked bool
}

// Current is the stored state the plan compares with. AccessLists list users by name; AccessListHashes maps an access
// list ID to username → bcrypt hash (proxy.Service.AccessListHashes). The objects an admin host uses (its networks,
// access list and certificate) are taken from Hosts.
type Current struct {
	Networks         []hosts.Network
	ProxyProfiles    []hosts.ProxyProfile
	AccessLists      []hosts.AccessList
	DNSCredentials   []certs.DNSCredential
	Certificates     []certs.Certificate
	Hosts            []hosts.Host
	AccessListHashes map[string]map[string]string
	// CheckHost runs the checks of the proxy service that need the running instance (proxy.Service.CheckHost:
	// ports npme reserves); nil skips them.
	CheckHost func(hosts.Host) error
	// CredentialValues returns the stored values of a DNS credential, to compare them with the values of the
	// document (only called for credentials the document has values for); nil: stored credentials are never updated.
	CredentialValues func(id string) (map[string]string, error)
	// Names resolves the sites and apps of site and app hosts (YAML v2). nil: only the host kinds of YAML v1 (proxy,
	// redirect, dead, stream) are planned, the others are blocked kind_not_supported.
	Names *Names
	// Managed reports whether a stored access list or DNS credential (kind fleetapply.KindAccessList or
	// KindDNSCredential) is a copy shared by the fleet controller; an update of one is blocked fleet_managed. nil:
	// nothing is a copy.
	Managed func(kind, id string) bool
}

// Changes is what applying the plan writes: new credentials and certificates, credentials whose values the document
// replaces (certs.Service.Import) and the batch of creates and updates (proxy.Service.ImportBatch). New objects have
// UUIDv7 IDs; blocked items are left out, and so are hosts whose site or app this import creates (they are planned
// again when the import runs, after the sites and apps are stored). Access list users carry a plain Password or a
// bcrypt PasswordHash (Batch.KeepHashes is set).
type Changes struct {
	Credentials       []certs.DNSCredential
	UpdateCredentials []certs.DNSCredential
	Certificates      []certs.Certificate
	Batch             proxy.Batch
}

// ref is how a document name resolves: the ID of the new or matched object, or blocked (a new object that is not
// created).
type ref struct {
	id      string
	blocked bool
}

type planner struct {
	cur   Current
	plan  Plan
	ch    Changes
	err   error
	refs  map[string]map[string]ref // kind → document name → resolution
	admin map[string]bool           // IDs of networks, access lists, certificates and proxy profiles an admin host uses
	// adminAllProfiles: an admin host uses every enabled proxy profile (ProxyProfileIDs nil)
	adminAllProfiles bool
	owner            map[string]hosts.Host // stored domain → its host (stored domains are normalized)
	// listens: stored stream listen ("tcp/2222") → its host; match: hostKey → stored host
	listens, match map[string]hosts.Host
	// docDomains, docListens: domain or listen → name of the document host that takes it (new, update or unchanged)
	docDomains, docListens map[string]string
	certNames              map[string]string // stored certificate ID → its name in an export (uniqueCertNames)
	certMatched            map[string]bool   // stored certificate IDs already matched by a document certificate
	secrets                bool              // the document header says it was exported with secrets
}

// BuildPlan matches every document object to a stored one by its natural key (Ruling 16): networks, proxy profiles,
// access lists and DNS credentials by name; certificates by name when exactly one stored certificate has it, else by
// source and domains; HTTP hosts by kind and domain set; streams by port and protocol. It merges and never deletes.
// The error is only set when IDs cannot be generated.
func BuildPlan(d Doc, cur Current) (Plan, Changes, error) {
	p := &planner{
		cur: cur, secrets: d.Secrets, refs: map[string]map[string]ref{}, admin: map[string]bool{}, owner: map[string]hosts.Host{},
		listens: map[string]hosts.Host{}, match: map[string]hosts.Host{}, docDomains: map[string]string{},
		docListens: map[string]string{}, certNames: uniqueCertNames(cur.Certificates), certMatched: map[string]bool{},
	}
	p.ch.Batch.KeepHashes = true
	for _, h := range cur.Hosts {
		for _, d := range h.Domains {
			p.owner[d] = h
		}
		for _, l := range listens(h) {
			p.listens[l] = h
		}
		if _, ok := p.match[hostKey(h)]; !ok {
			p.match[hostKey(h)] = h
		}
		if h.Kind != hosts.KindAdmin {
			continue
		}
		p.admin[h.AccessListID], p.admin[h.CertificateID] = true, true
		for _, id := range h.Network.NetworkIDs {
			p.admin[id] = true
		}
		// proxy profiles decide the client address the admin host's network policy checks
		if h.ProxyProfileIDs == nil {
			p.adminAllProfiles = true
		}
		for _, id := range h.ProxyProfileIDs {
			p.admin[id] = true
		}
	}
	delete(p.admin, "")

	for _, n := range d.Networks {
		p.network(n)
	}
	for _, pp := range d.ProxyProfiles {
		p.profile(pp)
	}
	for _, al := range d.AccessLists {
		p.accessList(al)
	}
	for _, c := range d.DNSCredentials {
		p.credential(c)
	}
	for _, c := range d.Certificates {
		p.certificate(c)
	}
	for _, h := range d.Hosts {
		p.host(h)
	}
	if p.err != nil {
		return Plan{}, Changes{}, p.err
	}
	p.plan.Counts = map[string]int{StatusNew: 0, StatusUpdate: 0, StatusUnchanged: 0, StatusBlocked: 0}
	for _, it := range p.plan.Items {
		p.plan.Counts[it.Status]++
	}
	p.plan.Blocked = p.plan.Counts[StatusBlocked] > 0
	return p.plan, p.ch, nil
}

func (p *planner) newID() string {
	u, err := uuid.NewV7()
	if err != nil {
		if p.err == nil {
			p.err = err
		}
		return ""
	}
	return u.String()
}

// begin starts an item; a second object of the same kind and name in the document is blocked.
func (p *planner) begin(kind, name string) (*Item, bool) {
	it := &Item{Kind: kind, Name: name}
	if p.refs[kind] == nil {
		p.refs[kind] = map[string]ref{}
	}
	_, dup := p.refs[kind][name]
	if dup {
		it.add(SeverityBlocking, "duplicate_name", "Another %s of this document has the name %q.", Label(kind), name)
	}
	return it, dup
}

// finish sets the status, records how the name resolves (unless it is a duplicate) and adds the item. It reports
// whether the item goes into Changes.
func (p *planner) finish(it *Item, status, id string, dup bool) bool {
	blocked := it.blocked()
	if !dup && it.Name != "" && it.Kind != KindHost {
		p.refs[it.Kind][it.Name] = ref{id: id, blocked: blocked && it.ExistingID == ""}
	}
	it.Status = status
	if blocked {
		it.Status = StatusBlocked
	}
	p.plan.Items = append(p.plan.Items, *it)
	return !blocked
}

// resolve maps a document reference to an ID: an object of the document first, else a stored one by name. Names and
// references are compared trimmed (strings.TrimSpace), like the object names of the document.
func (p *planner) resolve(it *Item, kind, name string) string {
	name = strings.TrimSpace(name)
	if r, ok := p.refs[kind][name]; ok {
		if r.blocked {
			it.add(SeverityBlocking, "reference_blocked", "%s %q is blocked in this import.", capital(Label(kind)), name)
			return ""
		}
		return r.id
	}
	var ids []string
	switch kind {
	case KindNetwork:
		ids = idsByName(p.cur.Networks, func(n hosts.Network) (string, string) { return n.ID, n.Name }, name)
	case KindProxyProfile:
		ids = idsByName(p.cur.ProxyProfiles, func(n hosts.ProxyProfile) (string, string) { return n.ID, n.Name }, name)
	case KindAccessList:
		ids = idsByName(p.cur.AccessLists, func(n hosts.AccessList) (string, string) { return n.ID, n.Name }, name)
	case KindDNSCredential:
		ids = idsByName(p.cur.DNSCredentials, func(n certs.DNSCredential) (string, string) { return n.ID, n.Name }, name)
	case KindCertificate:
		ids = idsByName(p.cur.Certificates, func(n certs.Certificate) (string, string) { return n.ID, n.Name }, name)
	}
	switch len(ids) {
	case 1:
		return ids[0]
	case 0:
		it.add(SeverityBlocking, "reference_missing", "%s %q is neither in the document nor in npme.", capital(Label(kind)), name)
	default:
		it.add(SeverityBlocking, "reference_missing", "More than one %s in npme is named %q: add it to the document.", Label(kind), name)
	}
	return ""
}

func idsByName[T any](list []T, key func(T) (string, string), name string) []string {
	var out []string
	for _, x := range list {
		if id, n := key(x); n == name {
			out = append(out, id)
		}
	}
	return out
}

func (p *planner) invalid(it *Item, err error) {
	it.add(SeverityBlocking, "invalid", "%s", err.Error())
}

// fleetCheck blocks a change of a copy shared by the fleet controller (an unchanged copy is not blocked: nothing is
// written).
func (p *planner) fleetCheck(it *Item, kind, id string) {
	if p.cur.Managed != nil && p.cur.Managed(kind, id) {
		it.add(SeverityBlocking, "fleet_managed",
			"The fleet controller shares this %s; change it on the controller (an import never changes a shared copy).", Label(it.Kind))
	}
}

// adminCheck blocks a change of an object an admin host uses.
func (p *planner) adminCheck(it *Item, id string) {
	if p.admin[id] {
		p.adminBlock(it)
	}
}

func (p *planner) adminBlock(it *Item) {
	it.add(SeverityBlocking, "admin_host_dependency",
		"The admin host uses this %s; change it in npme instead (an import never changes what the admin host depends on).", Label(it.Kind))
}

// Label is the text of an item kind in messages: "DNS credential", "access list", "proxy profile", ...
func Label(kind string) string {
	if kind == KindDNSCredential {
		return "DNS credential"
	}
	return strings.ReplaceAll(kind, "_", " ")
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func find[T any](list []T, match func(T) bool) (T, bool) {
	i := slices.IndexFunc(list, match)
	if i < 0 {
		var zero T
		return zero, false
	}
	return list[i], true
}

// ---- networks, proxy profiles, access lists ----

// sameCIDRs compares two CIDR lists as sets of canonical prefixes (netip.ParsePrefix + Masked), so another spelling,
// order or a duplicate is no change. A text that does not parse is compared as it is.
func sameCIDRs(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, c := range in {
			if p, err := netip.ParsePrefix(c); err == nil {
				c = p.Masked().String()
			}
			out = append(out, c)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

func (p *planner) network(dn Network) {
	n := hosts.Network{Name: strings.TrimSpace(dn.Name), CIDRs: slices.Clone(dn.CIDRs)}
	verr := n.Validate()
	it, dup := p.begin(KindNetwork, n.Name)
	if verr != nil {
		p.invalid(it, verr)
	}
	status := StatusNew
	if old, ok := find(p.cur.Networks, func(x hosts.Network) bool { return x.Name == n.Name }); ok {
		n.ID, it.ExistingID, status = old.ID, old.ID, StatusUnchanged
		if !sameCIDRs(old.CIDRs, n.CIDRs) {
			status = StatusUpdate
			p.adminCheck(it, old.ID)
		}
	} else {
		n.ID = p.newID()
	}
	if p.finish(it, status, n.ID, dup) {
		switch status {
		case StatusNew:
			p.ch.Batch.Networks = append(p.ch.Batch.Networks, n)
		case StatusUpdate:
			p.ch.Batch.Update.Networks = append(p.ch.Batch.Update.Networks, n)
		}
	}
}

func (p *planner) profile(dp ProxyProfile) {
	pp := hosts.ProxyProfile{
		Name: strings.TrimSpace(dp.Name), Kind: dp.Kind, Header: dp.Header, CIDRs: slices.Clone(dp.CIDRs), Enabled: dp.Enabled, AutoUpdate: dp.AutoUpdate,
	}
	verr := pp.Validate()
	it, dup := p.begin(KindProxyProfile, pp.Name)
	if verr != nil {
		p.invalid(it, verr)
	}
	status := StatusNew
	if old, ok := find(p.cur.ProxyProfiles, func(x hosts.ProxyProfile) bool { return x.Name == pp.Name }); ok {
		pp.ID, it.ExistingID, status = old.ID, old.ID, StatusUnchanged
		if old.Kind != pp.Kind || old.Header != pp.Header || !sameCIDRs(old.CIDRs, pp.CIDRs) ||
			old.Enabled != pp.Enabled || old.AutoUpdate != pp.AutoUpdate {
			status = StatusUpdate
			if p.admin[old.ID] || p.adminAllProfiles && (old.Enabled || pp.Enabled) {
				p.adminBlock(it)
			}
		}
	} else {
		pp.ID = p.newID()
		if p.adminAllProfiles && pp.Enabled {
			it.add(SeverityWarning, "admin_host_profile_added",
				"The admin host uses every enabled proxy profile: it trusts the client address header of this new profile too.")
		}
	}
	if p.finish(it, status, pp.ID, dup) {
		switch status {
		case StatusNew:
			p.ch.Batch.Profiles = append(p.ch.Batch.Profiles, pp)
		case StatusUpdate:
			p.ch.Batch.Update.Profiles = append(p.ch.Batch.Update.Profiles, pp)
		}
	}
}

// accessList: a user without password and password_hash keeps the stored hash of the same username; a new user
// without one blocks the item.
func (p *planner) accessList(da AccessList) {
	al := hosts.AccessList{Name: strings.TrimSpace(da.Name), Satisfy: da.Satisfy, PassAuth: da.PassAuth}
	for _, u := range da.Users {
		al.Users = append(al.Users, hosts.BasicUser{Username: u.Username, Password: u.Password, PasswordHash: u.PasswordHash})
	}
	for _, r := range da.Rules {
		al.Rules = append(al.Rules, hosts.IPRule{Action: r.Action, CIDR: r.CIDR})
	}
	it, dup := p.begin(KindAccessList, al.Name)
	old, found := find(p.cur.AccessLists, func(x hosts.AccessList) bool { return x.Name == al.Name })
	var hashes map[string]string
	if found {
		hashes = p.cur.AccessListHashes[old.ID]
	}
	var missing []int
	for i := range al.Users {
		u := &al.Users[i]
		switch {
		case u.Password != "":
		case u.PasswordHash != "":
			if err := proxy.CheckHash(u.PasswordHash); err != nil {
				it.add(SeverityBlocking, "invalid", "User %q: password_hash %s.", u.Username, err)
			}
		case hashes[u.Username] != "":
			u.PasswordHash = hashes[u.Username]
		default:
			it.add(SeverityBlocking, "access_list_password_missing",
				"User %q is new and has no password or password_hash: set one in the document.", u.Username)
			missing = append(missing, i)
		}
	}
	check := al
	check.Users = slices.Clone(al.Users)
	for _, i := range missing {
		check.Users[i].PasswordHash = "-" // placeholder, so Validate checks the rest
	}
	if err := check.Validate(); err != nil {
		p.invalid(it, err)
	}
	status := StatusNew
	if found {
		al.ID, it.ExistingID, status = old.ID, old.ID, StatusUnchanged
		if !sameAccessList(old, al, hashes) {
			status = StatusUpdate
			p.adminCheck(it, old.ID)
			p.fleetCheck(it, fleetapply.KindAccessList, old.ID)
		}
	} else {
		al.ID = p.newID()
	}
	if p.finish(it, status, al.ID, dup) {
		switch status {
		case StatusNew:
			p.ch.Batch.AccessLists = append(p.ch.Batch.AccessLists, al)
		case StatusUpdate:
			p.ch.Batch.Update.AccessLists = append(p.ch.Batch.Update.AccessLists, al)
		}
	}
}

// sameAccessList compares the stored list (users by name, hashes by username) with the document's version.
func sameAccessList(old, al hosts.AccessList, hashes map[string]string) bool {
	if old.Satisfy != al.Satisfy || old.PassAuth != al.PassAuth || !slices.Equal(old.Rules, al.Rules) || len(old.Users) != len(al.Users) {
		return false
	}
	for i, u := range al.Users {
		stored := hashes[u.Username]
		if old.Users[i].Username != u.Username || stored == "" {
			return false
		}
		if u.Password != "" {
			if bcrypt.CompareHashAndPassword([]byte(stored), []byte(u.Password)) != nil {
				return false
			}
		} else if u.PasswordHash != stored {
			return false
		}
	}
	return true
}

// ---- DNS credentials and certificates (create only) ----

// credential: a stored credential with the same name is updated when the document has other values for it (provider
// and values are replaced, sealed like a REST update; needs Current.CredentialValues); without values it stays as it
// is.
func (p *planner) credential(dc DNSCredential) {
	c := certs.DNSCredential{Name: strings.TrimSpace(dc.Name), Provider: dc.Provider, Values: maps.Clone(dc.Values)}
	it, dup := p.begin(KindDNSCredential, c.Name)
	if old, ok := find(p.cur.DNSCredentials, func(x certs.DNSCredential) bool { return x.Name == c.Name }); ok {
		it.ExistingID, c.ID = old.ID, old.ID
		maps.DeleteFunc(c.Values, func(_, v string) bool { return v == "" })
		if len(c.Values) == 0 || p.cur.CredentialValues == nil {
			if old.Provider != c.Provider {
				it.add(SeverityWarning, "dns_credential_differs",
					"A DNS credential with this name exists in npme with another provider; it stays as it is (the document has no values for it).")
			}
			p.finish(it, StatusUnchanged, old.ID, dup)
			return
		}
		if err := c.Validate(); err != nil {
			p.invalid(it, err)
		}
		status := StatusUpdate
		if old.Provider == c.Provider && !it.blocked() {
			stored, err := p.cur.CredentialValues(old.ID)
			switch {
			case err != nil:
				if p.err == nil {
					p.err = err
				}
			case maps.Equal(stored, c.Values):
				status = StatusUnchanged
			}
		}
		if status == StatusUpdate {
			p.fleetCheck(it, fleetapply.KindDNSCredential, old.ID)
		}
		if p.finish(it, status, old.ID, dup) && status == StatusUpdate {
			p.ch.UpdateCredentials = append(p.ch.UpdateCredentials, c)
		}
		return
	}
	c.ID = p.newID()
	if len(c.Values) == 0 {
		it.add(SeverityBlocking, "dns_credential_values_missing",
			"The document has no values for this new DNS credential: export with secrets, or create it in npme first.")
	} else if err := c.Validate(); err != nil {
		p.invalid(it, err)
	}
	if p.finish(it, StatusNew, c.ID, dup) {
		p.ch.Credentials = append(p.ch.Credentials, c)
	}
}

func (p *planner) certificate(dc Certificate) {
	c := certs.Certificate{
		Name: strings.TrimSpace(dc.Name), Source: dc.Source, Domains: slices.Clone(dc.Domains), Challenge: dc.Challenge,
		Email: dc.Email, Staging: dc.Staging, KeyType: dc.KeyType, CertPEM: dc.CertPEM, KeyPEM: dc.KeyPEM,
	}
	it, dup := p.begin(KindCertificate, c.Name)
	if dc.DNSCredential != "" {
		c.DNSCredentialID = p.resolve(it, KindDNSCredential, dc.DNSCredential)
	}
	if old, ok := p.matchCertificate(c); ok {
		it.ExistingID = old.ID
		if diff := certDiff(old, c, dc.DNSCredential != ""); len(diff) > 0 {
			it.add(SeverityWarning, "certificate_differs",
				"The certificate exists in npme and stays as it is (an import never changes certificates); different: %s.", strings.Join(diff, ", "))
		}
		p.finish(it, StatusUnchanged, old.ID, dup)
		return
	}
	c.ID = p.newID()
	switch {
	case c.CertPEM != "":
	case c.Source == certs.SourceCustom:
		it.add(SeverityBlocking, "certificate_unavailable",
			"The document has no PEM for this uploaded certificate: export with secrets, or upload the certificate in npme.")
	default:
		it.add(SeverityWarning, "cert_reissue", "The document has no PEM for this certificate: npme orders it after the import.")
	}
	if !it.blocked() {
		if _, err := certs.PrepareImportCertificate(c, time.Time{}); err != nil {
			p.invalid(it, err)
		}
	}
	if p.finish(it, StatusNew, c.ID, dup) {
		p.ch.Certificates = append(p.ch.Certificates, c)
	}
}

// matchCertificate: by the name an export gives the stored certificate (uniqueCertNames: the stored name, or
// "<name> (2)", … for later certificates with the same name), else the first stored certificate with the same source
// and domain set that no document certificate matched yet.
func (p *planner) matchCertificate(c certs.Certificate) (certs.Certificate, bool) {
	x, ok := find(p.cur.Certificates, func(x certs.Certificate) bool { return p.certNames[x.ID] == c.Name })
	if !ok {
		want := domainSet(c.Domains)
		x, ok = find(p.cur.Certificates, func(x certs.Certificate) bool {
			return !p.certMatched[x.ID] && x.Source == c.Source && slices.Equal(domainSet(x.Domains), want)
		})
	}
	if ok {
		p.certMatched[x.ID] = true
	}
	return x, ok
}

// certDiff names the document fields that differ from the stored certificate.
func certDiff(old, c certs.Certificate, hasCred bool) []string {
	var out []string
	add := func(differs bool, name string) {
		if differs {
			out = append(out, name)
		}
	}
	add(old.Name != c.Name, "name")
	add(old.Source != c.Source, "source")
	add(len(c.Domains) > 0 && !slices.Equal(domainSet(old.Domains), domainSet(c.Domains)), "domains")
	if c.Source == certs.SourceACME {
		add(old.Challenge != c.Challenge, "challenge")
		add(hasCred && c.DNSCredentialID != "" && old.DNSCredentialID != c.DNSCredentialID, "dns_credential")
		add(old.Email != c.Email, "email")
		add(old.Staging != c.Staging, "staging")
		add(c.KeyType != "" && old.KeyType != c.KeyType, "key_type")
	}
	add(c.CertPEM != "" && old.CertPEM != c.CertPEM, "cert_pem")
	return out
}

// domainSet normalizes, sorts and deduplicates domains (an invalid one is kept lowercased).
func domainSet(ds []string) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		n, err := hosts.NormalizeDomain("domains", d)
		if err != nil {
			n = strings.ToLower(d)
		}
		out = append(out, n)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ---- hosts ----

// host plans one host. security_headers absent keeps the stored preset of a matched host (none for a new one). A
// site or app host whose site or app this import creates is checked with a placeholder ID and applied only when the
// import runs (info checked_at_import).
func (p *planner) host(dh Host) {
	dh.Name = strings.TrimSpace(dh.Name)
	it, _ := p.begin(KindHost, dh.Name)
	kind := hosts.Kind(dh.Kind)
	switch {
	case kind == hosts.KindAdmin:
		it.add(SeverityBlocking, "kind_not_supported", "The admin host is never imported: change it in npme.")
	case !supportedKind(kind) && (p.cur.Names == nil || !v2HostKind(kind)):
		it.add(SeverityBlocking, "kind_not_supported", "Host kind %q is not supported in YAML v1 (proxy, redirect, dead and stream are).", dh.Kind)
	}
	if it.blocked() {
		p.finish(it, StatusNew, "", true)
		return
	}
	h := hosts.Host{
		Name: dh.Name, Kind: kind, Enabled: dh.Enabled == nil || *dh.Enabled, Domains: slices.Clone(dh.Domains),
		Network: hosts.NetworkPolicy{Mode: dh.Network.Mode, CIDRs: slices.Clone(dh.Network.CIDRs), Deny: dh.Network.Deny},
		TLS: hosts.TLSOptions{
			ForceHTTPS: dh.TLS.ForceHTTPS, HTTP2: dh.TLS.HTTP2, HSTS: dh.TLS.HSTS, HSTSSubdomains: dh.TLS.HSTSSubdomains,
		},
		Privacy: dh.Privacy, DeployEndpoint: dh.DeployEndpoint, Snippet: dh.Snippet,
	}
	if sh := dh.SecurityHeaders; sh != nil && *sh != securityHeadersNone {
		h.SecurityHeaders = *sh
	}
	if dh.CrowdSecAppSec != nil {
		h.CrowdSecAppSec = *dh.CrowdSecAppSec
	}
	if dh.Limits != nil {
		h.Limits = dh.Limits.model()
	}
	later := false // the host uses a site or app this import creates
	if ds := dh.Site; ds != nil {
		id, pending := p.target(it, KindSite, ds.Site)
		later = later || pending
		h.Site = &hosts.SiteConfig{SiteID: id, SPA: ds.SPA, CacheAssets: ds.CacheAssets, Previews: ds.Previews}
	}
	if da := dh.App; da != nil {
		id, pending := p.target(it, KindApp, da.App)
		later = later || pending
		h.App = &hosts.AppConfig{AppID: id, Websockets: da.Websockets, Previews: da.Previews}
	}
	if dhp := dh.Honeypot; dhp != nil {
		h.Honeypot = &hosts.HoneypotConfig{Response: dhp.Response, Ban: dhp.Ban, Status: dhp.Status} // an empty field gets its default (Normalize)
		if dhp.Site != "" {
			id, pending := p.target(it, KindSite, dhp.Site)
			later = later || pending
			h.Honeypot.SiteID = id
		}
	}
	// a host's own answers: kind inherit resets, absent keeps (below)
	for _, r := range []struct {
		doc *ResponseRef
		dst **hosts.Response
	}{{dh.BlockResponse, &h.BlockResponse}, {dh.LimitResponse, &h.LimitResponse}} {
		if r.doc == nil || r.doc.Kind == hosts.ResponseInherit {
			continue
		}
		resp := &hosts.Response{Kind: r.doc.Kind, Status: r.doc.Status, Body: r.doc.Body}
		if r.doc.Site != "" {
			id, pending := p.target(it, KindSite, r.doc.Site)
			later = later || pending
			resp.SiteID = id
		}
		*r.dst = resp
	}
	if dp := dh.Proxy; dp != nil {
		h.Proxy = &hosts.ProxyConfig{
			Scheme: dp.Scheme, Host: dp.ForwardHost, Port: dp.ForwardPort,
			Websockets: dp.Websockets, BlockExploits: dp.BlockExploits, Caching: dp.Caching,
		}
		for _, l := range dp.Locations {
			h.Proxy.Locations = append(h.Proxy.Locations, hosts.Location{
				Path: l.Path, Scheme: l.Scheme, Host: l.ForwardHost, Port: l.ForwardPort, Snippet: l.Snippet,
			})
		}
	}
	if r := dh.Redirect; r != nil {
		h.Redirect = &hosts.RedirectConfig{Scheme: r.Scheme, Domain: r.Domain, Code: r.Code, PreservePath: r.PreservePath}
	}
	if s := dh.Stream; s != nil {
		h.Stream = &hosts.StreamConfig{Port: s.Port, Protocol: s.Protocol, Host: s.ForwardHost, ForwardPort: s.ForwardPort}
	}
	if dh.AccessList != "" {
		h.AccessListID = p.resolve(it, KindAccessList, dh.AccessList)
	}
	if dh.Certificate != "" {
		h.CertificateID = p.resolve(it, KindCertificate, dh.Certificate)
	}
	for _, n := range dh.Network.Networks {
		h.Network.NetworkIDs = append(h.Network.NetworkIDs, p.resolve(it, KindNetwork, n))
	}
	if dh.ProxyProfiles != nil {
		h.ProxyProfileIDs = []string{}
		for _, n := range *dh.ProxyProfiles {
			h.ProxyProfileIDs = append(h.ProxyProfileIDs, p.resolve(it, KindProxyProfile, n))
		}
	}
	if it.blocked() {
		p.finish(it, StatusNew, "", true)
		return
	}
	if err := h.Normalize(); err != nil {
		p.invalid(it, err)
		p.finish(it, StatusNew, "", true)
		return
	}
	if p.cur.CheckHost != nil {
		if err := p.cur.CheckHost(h); err != nil {
			// a port npme reserves blocks the item like a port of another stream host, so a dry run keeps the plan
			if ve := (*hosts.ValidationError)(nil); errors.As(err, &ve) && strings.HasPrefix(ve.Field, "stream.") {
				it.add(SeverityBlocking, "port_conflict", "%s", err.Error())
			} else {
				p.invalid(it, err)
			}
			p.finish(it, StatusNew, "", true)
			return
		}
	}

	old, found := p.matchHost(h)
	if found {
		it.ExistingID = old.ID
		if dh.SecurityHeaders == nil {
			h.SecurityHeaders = old.SecurityHeaders // a v1 document, or a v2 document without the field
		}
		if dh.CrowdSecAppSec == nil {
			h.CrowdSecAppSec = old.CrowdSecAppSec
		}
		if dh.Limits == nil {
			h.Limits = old.Limits
		}
		if dh.BlockResponse == nil {
			h.BlockResponse = old.BlockResponse
		}
		if dh.LimitResponse == nil {
			h.LimitResponse = old.LimitResponse
		}
	}
	p.conflicts(it, h, old.ID)
	// A document exported without secrets keeps every stored snippet of a matched host that has no snippet text in
	// the document: the snippet can have been added after the export. A document with secrets sets them exactly.
	if dh.SnippetOmitted || (found && !p.secrets && !hasSnippet(h)) {
		if found {
			keepSnippets(&h, old)
		} else {
			h.Snippet = ""
			if h.Proxy != nil {
				for i := range h.Proxy.Locations {
					h.Proxy.Locations[i].Snippet = ""
				}
			}
			it.add(SeverityWarning, "snippet_not_imported", "The document has no snippets (exported without secrets): the new host gets none.")
		}
	}
	status := StatusNew
	if found {
		h.ID, status = old.ID, StatusUnchanged
		if !reflect.DeepEqual(comparable(old), comparable(h)) {
			status = StatusUpdate
		}
	} else {
		h.ID = p.newID()
	}
	if later && !it.blocked() {
		it.add(SeverityInfo, "checked_at_import", "Checked when it is imported: it uses an object this import creates.")
	}
	if p.finish(it, status, h.ID, true) {
		for _, d := range h.Domains {
			p.docDomains[d] = h.Name
		}
		for _, l := range listens(h) {
			p.docListens[l] = h.Name
		}
		if later {
			return
		}
		switch status {
		case StatusNew:
			p.ch.Batch.Hosts = append(p.ch.Batch.Hosts, h)
		case StatusUpdate:
			p.ch.Batch.Update.Hosts = append(p.ch.Batch.Update.Hosts, h)
		}
	}
}

// target resolves the site or app of a host by name (Current.Names). A site or app this import creates gets a
// placeholder ID (pending true); an unknown name or one that is blocked in this import blocks the item.
func (p *planner) target(it *Item, kind, name string) (id string, pending bool) {
	name = strings.TrimSpace(name)
	n := p.cur.Names
	if n != nil && n.Blocked(kind, name) {
		it.add(SeverityBlocking, "reference_blocked", "%s %q is blocked in this import.", capital(Label(kind)), name)
		return "", false
	}
	var ok bool
	if n != nil {
		id, pending, ok = n.ID(kind, name)
	}
	switch {
	case pending:
		return p.newID(), true
	case !ok:
		it.add(SeverityBlocking, "reference_missing", "%s %q is neither in the document nor in npme.", capital(Label(kind)), name)
	}
	return id, false
}

// matchHost finds the stored host of the same kind and domain set, or for streams the one with the same port and
// protocol.
func (p *planner) matchHost(h hosts.Host) (hosts.Host, bool) {
	x, ok := p.match[hostKey(h)]
	return x, ok
}

// hostKey is the natural key of a host: kind and domain set, for streams port and protocol.
func hostKey(h hosts.Host) string {
	if h.Kind == hosts.KindStream && h.Stream != nil {
		return "stream/" + strconv.Itoa(h.Stream.Port) + "/" + h.Stream.Protocol
	}
	return string(h.Kind) + "/" + strings.Join(h.Domains, ",")
}

// listens returns the stream listens of h ("tcp/2222", "udp/2222"); none for other hosts.
func listens(h hosts.Host) []string {
	if h.Kind != hosts.KindStream || h.Stream == nil {
		return nil
	}
	var out []string
	for _, proto := range []string{"tcp", "udp"} {
		if h.Stream.Protocol == proto || h.Stream.Protocol == "both" {
			out = append(out, proto+"/"+strconv.Itoa(h.Stream.Port))
		}
	}
	return out
}

// conflicts blocks a host whose domains or stream listens overlap a stored host other than its match (matchedID) or
// a host planned earlier from the document (new, update or unchanged).
func (p *planner) conflicts(it *Item, h hosts.Host, matchedID string) {
	reported := map[string]bool{}
	for _, l := range listens(h) {
		if x, ok := p.listens[l]; ok && x.ID != matchedID && !reported[x.ID] {
			reported[x.ID] = true
			it.add(SeverityBlocking, "port_conflict", "Port %s is used by the stream host %q.", l, x.Name)
		}
		if name, ok := p.docListens[l]; ok && !reported["doc:"+name] {
			reported["doc:"+name] = true
			it.add(SeverityBlocking, "port_conflict", "Port %s is also used by the stream host %q of this document.", l, name)
		}
	}
	for _, d := range h.Domains {
		if x, ok := p.owner[d]; ok && x.ID != matchedID {
			it.add(SeverityBlocking, "domain_conflict", "The domain %s belongs to the host %q.", d, x.Name)
		}
		if name, ok := p.docDomains[d]; ok {
			it.add(SeverityBlocking, "domain_conflict", "The domain %s is also used by the host %q of this document.", d, name)
		}
	}
}

// hasSnippet reports whether h has a server or location snippet.
func hasSnippet(h hosts.Host) bool {
	if h.Snippet != "" {
		return true
	}
	return h.Proxy != nil && slices.ContainsFunc(h.Proxy.Locations, func(l hosts.Location) bool { return l.Snippet != "" })
}

// keepSnippets gives h the stored snippets of old: the server snippet and every location snippet by path.
func keepSnippets(h *hosts.Host, old hosts.Host) {
	h.Snippet = old.Snippet
	if h.Proxy == nil {
		return
	}
	stored := map[string]string{}
	if old.Proxy != nil {
		for _, l := range old.Proxy.Locations {
			stored[l.Path] = l.Snippet
		}
	}
	for i := range h.Proxy.Locations {
		h.Proxy.Locations[i].Snippet = stored[h.Proxy.Locations[i].Path]
	}
}

// comparable is h without ID and timestamps and with empty lists as nil (nil vs empty ProxyProfileIDs stays: all
// vs none).
func comparable(h hosts.Host) hosts.Host {
	h.ID, h.CreatedAt, h.UpdatedAt = "", time.Time{}, time.Time{}
	h.Domains, h.Network.NetworkIDs, h.Network.CIDRs = list(h.Domains), list(h.Network.NetworkIDs), list(h.Network.CIDRs)
	if h.Proxy != nil {
		px := *h.Proxy
		if len(px.Locations) == 0 {
			px.Locations = nil
		}
		h.Proxy = &px
	}
	return h
}
