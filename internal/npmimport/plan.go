package npmimport

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs/dnscatalog"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

// Existing is the current npme state the plan compares with.
type Existing struct {
	Hosts        []hosts.Host
	AccessLists  []hosts.AccessList
	Certificates []certs.Certificate
	Credentials  []certs.DNSCredential
}

// Checkers are the service checks the plan runs (injected for tests).
type Checkers struct {
	Host func(hosts.Host) (hosts.Host, error)                  // proxy.Service.CheckHost with ctx bound
	DNS  func(provider string, values map[string]string) error // certs.Service.CheckDNSCredential with ctx bound
	Now  time.Time
}

// Issue severities.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityBlocking = "blocking"
)

// Item statuses.
const (
	StatusNew     = "new"
	StatusExists  = "exists"
	StatusMerged  = "merged"
	StatusBlocked = "blocked"
)

const (
	kindCredential  = "dns_credential"
	kindCertificate = "certificate"
	kindAccessList  = "access_list"
	kindProxyHost   = "proxy_host"
	kindRedirection = "redirection_host"
	kindDeadHost    = "dead_host"
	kindStream      = "stream"
)

// kindOrder is the order of the plan items.
var kindOrder = map[string]int{
	kindCredential: 0, kindCertificate: 1, kindAccessList: 2, kindProxyHost: 3, kindRedirection: 4, kindDeadHost: 5, kindStream: 6,
}

// Issue is one finding about an item. Severity is info, warning or blocking (a blocking issue sets status blocked);
// Code is a stable snake_case identifier; Message is short plain English without secrets.
type Issue struct{ Severity, Code, Message string }

// Item is one NPM object (or one DNS credential group) and what the import does with it. Name, Summary and Issues
// never contain secrets; the mapped objects (Host, AccessList, Cert, Credential) do and must not be returned.
type Item struct {
	Key        string // "<kind>:<npm id>"; credentials "dns_credential:<n>" (n = 1-based group number)
	Kind       string // proxy_host | redirection_host | dead_host | stream | access_list | certificate | dns_credential
	NPMID      int
	Name       string
	Summary    string // one line, never secrets
	Status     string // new | exists | merged | blocked
	Enabled    bool
	DependsOn  []string
	ExistingID string // status exists: the npme object used instead
	MergedInto string // status merged: key of the kept certificate
	HasSnippet bool
	Issues     []Issue
	// Set for status new (IDs pre-assigned, UUIDv7); blocked items may keep theirs for display.
	Host       *hosts.Host          `json:"-"`
	AccessList *hosts.AccessList    `json:"-"` // users with plain-text Password
	Cert       *certs.Certificate   `json:"-"`
	Credential *certs.DNSCredential `json:"-"`
}

func (it *Item) add(severity, code, format string, a ...any) {
	it.Issues = append(it.Issues, Issue{Severity: severity, Code: code, Message: oneLine(fmt.Sprintf(format, a...), 600)})
}

func (it *Item) blocked() bool {
	return slices.ContainsFunc(it.Issues, func(i Issue) bool { return i.Severity == SeverityBlocking })
}

// settle sets the status from the issues: blocked when one is blocking, else new.
func (it *Item) settle() {
	it.Status = StatusNew
	if it.blocked() {
		it.Status = StatusBlocked
	}
}

// exists marks the item as already present in npme; earlier issues no longer apply.
func (it *Item) exists(id, what string) {
	it.Status, it.ExistingID, it.DependsOn = StatusExists, id, nil
	it.Issues = nil
	it.add(SeverityInfo, "exists", "Already in npme (%s); the existing object is used.", what)
}

// Plan is the import plan. Order: dns_credential, certificate, access_list, proxy_host, redirection_host,
// dead_host, stream; by NPM id.
type Plan struct{ Items []Item }

// Selected is a resolved selection in dependency order with the item key of every object.
type Selected struct {
	Set                                                       certs.ImportSet
	AccessLists                                               []hosts.AccessList
	Hosts                                                     []hosts.Host
	CredentialKeys, CertificateKeys, AccessListKeys, HostKeys []string // parallel to the slices above
	AutoIncluded                                              []string
}

// DefaultSelection returns the key of every new item. A DNS credential is included only when a new item depends on it.
func (p Plan) DefaultSelection() []string {
	needed := map[string]bool{}
	for _, it := range p.Items {
		if it.Status == StatusNew {
			for _, d := range it.DependsOn {
				needed[d] = true
			}
		}
	}
	var out []string
	for _, it := range p.Items {
		if it.Status == StatusNew && (it.Kind != kindCredential || needed[it.Key]) {
			out = append(out, it.Key)
		}
	}
	return out
}

func selectionErr(format string, a ...any) error {
	return &hosts.ValidationError{Field: "selection", Reason: fmt.Sprintf(format, a...)}
}

// Resolve adds the dependencies of the selected items. An unknown key, or a key whose status is not new → error
// wrapping hosts.ErrInvalid with a detail naming the key.
func (p Plan) Resolve(selection []string) (Selected, error) {
	idx := make(map[string]int, len(p.Items))
	for i, it := range p.Items {
		idx[it.Key] = i
	}
	want := map[string]bool{}
	var visit func(key, neededBy string) error
	visit = func(key, neededBy string) error {
		if want[key] {
			return nil
		}
		i, ok := idx[key]
		if !ok {
			return selectionErr("item %q is not part of this import", key)
		}
		if st := p.Items[i].Status; st != StatusNew {
			if neededBy != "" {
				return selectionErr("item %q (needed by %q) cannot be imported (status %s)", key, neededBy, st)
			}
			return selectionErr("item %q cannot be imported (status %s)", key, st)
		}
		want[key] = true
		for _, d := range p.Items[i].DependsOn {
			if err := visit(d, key); err != nil {
				return err
			}
		}
		return nil
	}
	picked := map[string]bool{}
	for _, k := range selection {
		picked[k] = true
		if err := visit(k, ""); err != nil {
			return Selected{}, err
		}
	}

	var s Selected
	for _, it := range p.Items { // plan order is dependency order
		if !want[it.Key] {
			continue
		}
		if !picked[it.Key] {
			s.AutoIncluded = append(s.AutoIncluded, it.Key)
		}
		switch {
		case it.Credential != nil:
			d := *it.Credential
			d.Values = maps.Clone(d.Values)
			s.Set.Credentials = append(s.Set.Credentials, d)
			s.CredentialKeys = append(s.CredentialKeys, it.Key)
		case it.Cert != nil:
			c := *it.Cert
			c.Domains = slices.Clone(c.Domains)
			s.Set.Certificates = append(s.Set.Certificates, c)
			s.CertificateKeys = append(s.CertificateKeys, it.Key)
		case it.AccessList != nil:
			al := *it.AccessList
			al.Users, al.Rules = slices.Clone(al.Users), slices.Clone(al.Rules)
			s.AccessLists = append(s.AccessLists, al)
			s.AccessListKeys = append(s.AccessListKeys, it.Key)
		case it.Host != nil:
			s.Hosts = append(s.Hosts, cloneHost(*it.Host))
			s.HostKeys = append(s.HostKeys, it.Key)
		default:
			return Selected{}, selectionErr("item %q has nothing to import", it.Key)
		}
	}
	slices.Sort(s.AutoIncluded)
	return s, nil
}

func cloneHost(h hosts.Host) hosts.Host {
	h.Domains = slices.Clone(h.Domains)
	h.ProxyProfileIDs = slices.Clone(h.ProxyProfileIDs)
	h.Network.NetworkIDs, h.Network.CIDRs = slices.Clone(h.Network.NetworkIDs), slices.Clone(h.Network.CIDRs)
	if h.Proxy != nil {
		pc := *h.Proxy
		pc.Locations = slices.Clone(pc.Locations)
		h.Proxy = &pc
	}
	if h.Redirect != nil {
		rc := *h.Redirect
		h.Redirect = &rc
	}
	if h.Stream != nil {
		sc := *h.Stream
		h.Stream = &sc
	}
	return h
}

// ---- building ----

type certInfo struct {
	npm     Certificate
	key     string
	name    string
	domains []string           // normalized NPM domains
	pem     *certs.Certificate // the first usable PEM pair, parsed as a custom certificate
	pemErr  error              // why the first PEM pair was not usable
	kept    *certInfo          // merged: the certificate used instead
	cred    *credGroup         // mapped DNS credentials
	item    *Item
}

type credGroup struct {
	m       DNSMapping
	plugins []string
	dropped []string
	item    *Item
}

type planner struct {
	snap  Snapshot
	files Files
	ex    Existing
	ck    Checkers
	err   error

	certs     map[int]*certInfo
	lists     map[int]*Item
	listNames map[string]bool   // access list names used by this plan
	domains   map[string]string // domain → key of an earlier new host of this plan
	ports     map[int][]portUse // stream port → earlier new streams of this plan
}

type portUse struct{ protocol, key string }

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

// BuildPlan maps an NPM snapshot to npme objects and compares them with the existing state. It never writes.
func BuildPlan(snap Snapshot, files Files, ex Existing, ck Checkers) (Plan, error) {
	if ck.Host == nil {
		ck.Host = func(h hosts.Host) (hosts.Host, error) { err := h.Normalize(); return h, err }
	}
	p := &planner{snap: snap, files: files, ex: ex, ck: ck,
		certs: map[int]*certInfo{}, lists: map[int]*Item{}, listNames: map[string]bool{}, domains: map[string]string{}, ports: map[int][]portUse{}}

	infos := p.prepareCerts()
	groups := p.credentials(infos)
	var items []*Item
	for _, g := range groups {
		items = append(items, g.item)
	}
	for _, ci := range infos {
		items = append(items, p.certificate(ci))
	}
	for _, a := range snap.AccessLists {
		items = append(items, p.accessList(a))
	}
	for _, h := range snap.ProxyHosts {
		items = append(items, p.proxyHost(h))
	}
	for _, r := range snap.Redirections {
		items = append(items, p.redirection(r))
	}
	for _, d := range snap.DeadHosts {
		items = append(items, p.deadHost(d))
	}
	for _, s := range snap.Streams {
		items = append(items, p.stream(s))
	}
	if p.err != nil {
		return Plan{}, p.err
	}
	plan := Plan{Items: make([]Item, len(items))}
	for i, it := range items {
		plan.Items[i] = *it
	}
	slices.SortStableFunc(plan.Items, func(a, b Item) int {
		if d := kindOrder[a.Kind] - kindOrder[b.Kind]; d != 0 {
			return d
		}
		return a.NPMID - b.NPMID
	})
	return plan, nil
}

// prepareCerts reads the PEM of every NPM certificate, merges duplicates (Ruling 6) and finds existing ones.
func (p *planner) prepareCerts() []*certInfo {
	var infos []*certInfo
	for _, c := range p.snap.Certificates {
		ci := &certInfo{npm: c, key: fmt.Sprintf("%s:%d", kindCertificate, c.ID), domains: normDomains(c.Domains)}
		ci.name = cleanName(c.NiceName)
		if ci.name == "" {
			ci.name = cleanName(strings.Join(c.Domains, ", "))
		}
		if ci.name == "" {
			ci.name = fmt.Sprintf("Certificate %d", c.ID)
		}
		var cands []PEMPair
		if c.Provider == "letsencrypt" {
			if pp, ok := p.files.LetsEncrypt[c.ID]; ok {
				cands = append(cands, pp)
			}
		} else {
			if c.CertPEM != "" || c.KeyPEM != "" {
				chain := c.CertPEM
				if c.IntermediatePEM != "" {
					chain = strings.TrimRight(chain, "\n") + "\n" + c.IntermediatePEM
				}
				cands = append(cands, PEMPair{Chain: chain, Key: c.KeyPEM})
			}
			if pp, ok := p.files.CustomSSL[c.ID]; ok {
				cands = append(cands, pp)
			}
		}
		for _, cand := range cands {
			parsed, err := certs.PrepareImportCertificate(certs.Certificate{Source: certs.SourceCustom, Name: ci.name,
				CertPEM: cand.Chain, KeyPEM: cand.Key}, p.ck.Now)
			if err == nil {
				ci.pem = &parsed
				break
			}
			if ci.pemErr == nil {
				ci.pemErr = err
			}
		}
		p.certs[c.ID] = ci
		infos = append(infos, ci)
	}

	// duplicates: same provider and domain set → keep the usable PEM with the latest NotAfter, else the lowest id
	groups := map[string][]*certInfo{}
	var order []string
	for _, ci := range infos {
		k := certProvider(ci.npm) + "\x00" + strings.Join(ci.domains, ",")
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], ci)
	}
	for _, k := range order {
		g := groups[k]
		best := g[0]
		for _, ci := range g[1:] {
			switch {
			case ci.pem != nil && (best.pem == nil || ci.pem.NotAfter.After(best.pem.NotAfter)):
				best = ci
			case (ci.pem == nil) == (best.pem == nil) && (ci.pem == nil || ci.pem.NotAfter.Equal(best.pem.NotAfter)) && ci.npm.ID < best.npm.ID:
				best = ci
			}
		}
		for _, ci := range g {
			if ci != best {
				ci.kept = best
			}
		}
	}

	for _, ci := range infos {
		if ci.kept != nil {
			continue
		}
		for _, e := range p.ex.Certificates {
			ed := normDomains(e.Domains)
			if e.Name == ci.name && (slices.Equal(ed, ci.domains) || ci.pem != nil && slices.Equal(ed, normDomains(ci.pem.Domains))) {
				ci.item = &Item{Key: ci.key, Kind: kindCertificate, NPMID: ci.npm.ID, Name: ci.name, Enabled: true,
					Summary: oneLine(certLabel(e.Source)+": "+joinDomains(e.Domains), 200)}
				ci.item.exists(e.ID, fmt.Sprintf("certificate %q", e.Name))
				break
			}
		}
	}
	return infos
}

// certLabel names an NPM provider or an npme source for summaries.
func certLabel(source string) string {
	if source == "letsencrypt" || source == certs.SourceACME {
		return "Let's Encrypt"
	}
	return "custom"
}

func certProvider(c Certificate) string {
	if c.Provider == "letsencrypt" {
		return "letsencrypt"
	}
	return "other"
}

// credentials groups the mapped DNS credentials of all Let's Encrypt certificates with a DNS challenge (Ruling 7),
// in NPM id order, so group numbers and names are the same for the same snapshot whatever exists in npme; then it
// checks the new ones that a certificate to import (neither existing nor merged) needs.
func (p *planner) credentials(infos []*certInfo) []*credGroup {
	var groups []*credGroup
	byKey := map[string]*credGroup{}
	sorted := slices.Clone(infos)
	slices.SortStableFunc(sorted, func(a, b *certInfo) int { return a.npm.ID - b.npm.ID })
	for _, ci := range sorted {
		c := ci.npm
		if c.Provider != "letsencrypt" || !c.DNSChallenge {
			continue
		}
		m, ok := MapDNS(c.DNSProvider, c.DNSCredentials)
		if !ok {
			continue
		}
		k := m.Provider
		for _, f := range slices.Sorted(maps.Keys(m.Values)) {
			k += "\x00" + f + "=" + m.Values[f]
		}
		g := byKey[k]
		if g == nil {
			g = &credGroup{m: m}
			byKey[k] = g
			groups = append(groups, g)
		}
		if !slices.Contains(g.plugins, c.DNSProvider) {
			g.plugins = append(g.plugins, c.DNSProvider)
		}
		for _, d := range m.Dropped {
			if !slices.Contains(g.dropped, d) {
				g.dropped = append(g.dropped, d)
			}
		}
		ci.cred = g
	}
	needed := map[*credGroup]bool{}
	for _, ci := range infos {
		if ci.cred != nil && ci.kept == nil && ci.item == nil { // ci.item is set here only for existing certificates
			needed[ci.cred] = true
		}
	}

	perProvider := map[string]int{}
	for n, g := range groups {
		prov := g.m.Provider
		if cp, ok := dnscatalog.Get(prov); ok && cp.Name != "" {
			prov = cp.Name
		}
		perProvider[prov]++
		name := prov + " (NPM)"
		if c := perProvider[prov]; c > 1 {
			name = fmt.Sprintf("%s (NPM %d)", prov, c)
		}
		it := &Item{Key: fmt.Sprintf("%s:%d", kindCredential, n+1), Kind: kindCredential, Name: name, Enabled: true,
			Summary: oneLine(prov+": "+strings.Join(slices.Sorted(maps.Keys(g.m.Values)), ", "), 200)}
		g.item = it
		if i := slices.IndexFunc(p.ex.Credentials, func(d certs.DNSCredential) bool { return d.Name == name }); i >= 0 {
			it.exists(p.ex.Credentials[i].ID, fmt.Sprintf("DNS credential %q", name))
			continue
		}
		if len(g.dropped) > 0 {
			var shown []string
			for _, d := range g.dropped {
				if safeKeyName(d) {
					shown = append(shown, d)
				}
			}
			slices.Sort(shown)
			if other := len(g.dropped) - len(shown); other > 0 {
				shown = append(shown, plural(other, "other key"))
			}
			it.add(SeverityInfo, "dns_field_dropped", "NPM credential keys npme does not use: %s.", strings.Join(shown, ", "))
		}
		for _, pl := range g.plugins {
			if note := DNSNote(pl); note != "" {
				it.add(SeverityWarning, "dns_credentials_check", "%s", note)
			}
		}
		if p.ck.DNS != nil && needed[g] {
			err := p.ck.DNS(g.m.Provider, g.m.Values)
			if errors.Is(err, certs.ErrIssuanceBusy) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				if p.err == nil {
					p.err = err // retryable: the preview fails as a whole
				}
			} else if err != nil {
				it.add(SeverityBlocking, "dns_credentials_invalid", "The DNS credentials did not pass the check: %s", scrubValues(err.Error(), g.m.Values))
			}
		}
		it.settle()
		if it.Status == StatusNew {
			it.Credential = &certs.DNSCredential{ID: p.newID(), Name: name, Provider: g.m.Provider, Values: maps.Clone(g.m.Values)}
		}
	}
	return groups
}

// iniKeyRe matches INI key names that may be shown.
var iniKeyRe = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)

// safeKeyName reports whether a dropped INI key (as written in NPM) is shown by name. A line without a real key
// (for example a bare base64 secret that contains "=") must not be shown, so the name must be lower-case as written
// and contain "_" like every certbot key (dns_*, certbot_dns_*, aws_*).
func safeKeyName(k string) bool { return iniKeyRe.MatchString(k) && strings.Contains(k, "_") }

// certificate builds the item of one NPM certificate (Rulings 5 and 6).
func (p *planner) certificate(ci *certInfo) *Item {
	c := ci.npm
	if ci.kept != nil {
		it := &Item{Key: ci.key, Kind: kindCertificate, NPMID: c.ID, Name: ci.name, Enabled: true, Status: StatusMerged,
			MergedInto: ci.kept.key, Summary: oneLine(certLabel(certProvider(c))+": "+joinDomains(c.Domains), 200)}
		it.add(SeverityInfo, "certificate_merged", "Same domains as %s; hosts use that certificate.", ci.kept.key)
		ci.item = it
		return it
	}
	if ci.item != nil { // exists
		return ci.item
	}
	it := &Item{Key: ci.key, Kind: kindCertificate, NPMID: c.ID, Name: ci.name, Enabled: true}
	ci.item = it
	if ci.pem == nil && ci.pemErr != nil && !(p.files.FromAPI && c.Provider != "letsencrypt") {
		it.add(SeverityWarning, "cert_files_invalid", "The certificate files are not usable (%s); they are ignored.", reason(ci.pemErr))
	}
	out := certs.Certificate{ID: p.newID(), Name: ci.name}

	if c.Provider != "letsencrypt" {
		if ci.pem == nil && p.files.FromAPI {
			it.add(SeverityBlocking, "certificate_unavailable",
				"NPM's API does not return the private key of uploaded certificates: upload the certificate in npme after the import, or use the database or folder source.")
		} else if ci.pem == nil {
			it.add(SeverityBlocking, "certificate_unavailable",
				"No usable certificate and key (NPM database or custom_ssl/npm-%d): the certificate cannot be imported.", c.ID)
		} else {
			out.Source, out.CertPEM, out.KeyPEM = certs.SourceCustom, ci.pem.CertPEM, ci.pem.KeyPEM
		}
	} else {
		wildcard := slices.ContainsFunc(ci.domains, func(d string) bool { return strings.HasPrefix(d, "*.") })
		dnsReady, fallback := false, ""
		var cred *Item
		if c.DNSChallenge {
			switch {
			case ci.cred == nil && p.files.FromAPI:
				msg := "NPM's API does not return DNS credentials. The certificate is imported as uploaded"
				if ci.pem != nil {
					msg += " (expires on " + ci.pem.NotAfter.Format("2006-01-02") + ")"
				}
				it.add(SeverityWarning, "dns_credentials_not_exported",
					"%s; create a DNS credential for %s in npme and switch the certificate to DNS validation before then.", msg, cut(c.DNSProvider, 64))
				fallback = "NPM's API does not return its DNS credentials"
			case ci.cred == nil:
				it.add(SeverityWarning, "dns_provider_unmapped",
					"npme has no DNS provider for NPM's DNS plugin %q, or its credentials are empty; npme cannot renew this certificate with DNS validation.",
					cut(c.DNSProvider, 64))
				if note := DNSNote(c.DNSProvider); note != "" {
					it.add(SeverityWarning, "dns_credentials_check", "%s", note)
				}
				fallback = "its DNS provider is not supported"
			case ci.cred.item.Status == StatusNew || ci.cred.item.Status == StatusExists:
				dnsReady, cred = true, ci.cred.item
			default:
				fallback = "its DNS credentials did not pass the check"
			}
		}
		if fallback == "" && wildcard && !dnsReady {
			fallback = "a wildcard certificate needs DNS validation"
		}
		challenge := certs.ChallengeHTTP
		if dnsReady {
			challenge = certs.ChallengeDNS
		}
		acme := func() {
			out.Source, out.Challenge, out.Domains, out.Email = certs.SourceACME, challenge, slices.Clone(c.Domains), validEmail(c.Email)
			if dnsReady {
				if cred.Status == StatusExists {
					out.DNSCredentialID = cred.ExistingID
				} else {
					out.DNSCredentialID = cred.Credential.ID
					it.DependsOn = append(it.DependsOn, cred.Key)
				}
			}
		}
		switch {
		case ci.pem != nil && fallback == "":
			acme()
			out.CertPEM, out.KeyPEM = ci.pem.CertPEM, ci.pem.KeyPEM
		case ci.pem != nil:
			out.Source, out.CertPEM, out.KeyPEM = certs.SourceCustom, ci.pem.CertPEM, ci.pem.KeyPEM
			it.add(SeverityWarning, "cert_custom_fallback",
				"npme cannot renew this certificate (%s). It is imported as an uploaded certificate that expires on %s; replace it before then.",
				fallback, ci.pem.NotAfter.Format("2006-01-02"))
		default:
			if slices.Contains(p.files.TooLarge, c.ID) {
				it.add(SeverityWarning, "certificate_too_large",
					"The certificate files were left out: the downloaded certificates exceed %d MiB in total.", MaxPEMBytes>>20)
			}
			if p.files.Unreadable > 0 {
				it.add(SeverityWarning, "files_unreadable",
					"%d files in the mounted folder could not be read (permission denied). Give npme read access to NPM's letsencrypt folder, or upload an archive instead.",
					p.files.Unreadable)
			}
			if p.files.FromAPI && c.DNSChallenge && !dnsReady {
				it.add(SeverityBlocking, "certificate_unavailable",
					"NPM's API does not return DNS credentials and the certificate files could not be downloaded: create a DNS credential and order the certificate in npme after the import, or use the database or folder source.")
				break
			}
			if wildcard && !dnsReady {
				it.add(SeverityBlocking, "certificate_unavailable",
					"No usable certificate files, and a wildcard certificate needs DNS validation, which is not available: the certificate cannot be imported.")
				break
			}
			acme()
			out.KeyType = "rsa2048"
			if c.KeyType == "ecdsa" {
				out.KeyType = "ec256"
			}
			msg := "No usable certificate files: npme orders a new certificate after the import. HTTP validation succeeds only after traffic for these domains reaches npme."
			if dnsReady {
				msg = "No usable certificate files: npme orders a new certificate with DNS validation after the import."
			}
			if !p.files.FoundLetsEncrypt {
				msg = "NPM's letsencrypt folder was not part of the import. " + msg
			}
			it.add(SeverityWarning, "cert_reissue", "%s", msg)
		}
	}

	if out.Source != "" {
		prepared, err := certs.PrepareImportCertificate(out, p.ck.Now)
		if err != nil {
			it.add(SeverityBlocking, "invalid", "%s", err.Error())
		} else {
			it.Cert = &prepared
			switch {
			case prepared.Ready() && !p.ck.Now.Before(prepared.NotAfter):
				it.add(SeverityWarning, "cert_expired", "The certificate expired on %s.", prepared.NotAfter.Format("2006-01-02"))
			case prepared.Ready() && prepared.Due(p.ck.Now):
				msg := "The renewal window has started: npme renews this certificate right after the import."
				if prepared.Challenge == certs.ChallengeHTTP {
					msg += " HTTP validation succeeds only after traffic reaches npme; until then the current certificate stays in use."
				}
				it.add(SeverityInfo, "renewal_due", "%s", msg)
			}
		}
	}
	label, domains := certLabel(certProvider(c)), c.Domains
	if it.Cert != nil {
		label, domains = certLabel(it.Cert.Source), it.Cert.Domains
	}
	summary := label + ": " + joinDomains(domains)
	if it.Cert != nil && it.Cert.Ready() {
		summary += ", expires " + it.Cert.NotAfter.Format("2006-01-02")
	}
	it.Summary = oneLine(summary, 200)
	it.settle()
	if it.Status != StatusNew && it.Cert == nil {
		it.DependsOn = nil
	}
	return it
}

// accessList maps one NPM access list (Ruling 8).
func (p *planner) accessList(a AccessList) *Item {
	name := cleanName(a.Name)
	if name == "" {
		name = fmt.Sprintf("Access list %d", a.ID)
	}
	base := name
	for n := 2; p.listNames[name]; n++ {
		sfx := fmt.Sprintf(" (%d)", n)
		name = cut(base, maxNameRunes-utf8.RuneCountInString(sfx)) + sfx
	}
	p.listNames[name] = true

	it := &Item{Key: fmt.Sprintf("%s:%d", kindAccessList, a.ID), Kind: kindAccessList, NPMID: a.ID, Name: name, Enabled: true}
	p.lists[a.ID] = it
	al := hosts.AccessList{ID: p.newID(), Name: name, Satisfy: "all", PassAuth: a.PassAuth}
	if a.SatisfyAny {
		al.Satisfy = "any"
	}
	var hidden []string // users NPM's API returned without password
	for _, u := range a.Users {
		if p.files.FromAPI {
			hidden = append(hidden, u.Username)
			continue
		}
		try := append(slices.Clone(al.Users), hosts.BasicUser{Username: u.Username, Password: u.Password})
		if _, err := proxy.CheckAccessList(hosts.AccessList{Name: "check", Satisfy: "all", Users: try}); err != nil {
			it.add(SeverityWarning, "user_skipped", "User %q skipped: %s.", cut(u.Username, 64), reason(err))
			continue
		}
		al.Users = try
	}
	for i, cl := range a.Clients {
		dir := strings.ToLower(strings.TrimSpace(cl.Directive))
		addr := strings.TrimSpace(cl.Address)
		if dir != "allow" && dir != "deny" {
			it.add(SeverityBlocking, "ip_rule_invalid", "IP rule %d: %q is not allow or deny.", i+1, cut(cl.Directive, 64))
			continue
		}
		switch pfx, ok := clientCIDR(addr); {
		case addr == "all":
			al.Rules = append(al.Rules, hosts.IPRule{Action: dir, CIDR: "0.0.0.0/0"}, hosts.IPRule{Action: dir, CIDR: "::/0"})
		case ok:
			al.Rules = append(al.Rules, hosts.IPRule{Action: dir, CIDR: pfx})
		default:
			it.add(SeverityBlocking, "ip_rule_invalid", "IP rule %d: %q is not an IP address or CIDR.", i+1, cut(addr, 64))
		}
	}
	// NPM's _access.conf always ends the client rules with "deny all"; npme adds it only after an allow rule.
	if len(a.Clients) > 0 && !endsWithDenyAll(al.Rules) {
		al.Rules = append(al.Rules, hosts.IPRule{Action: "deny", CIDR: "0.0.0.0/0"}, hosts.IPRule{Action: "deny", CIDR: "::/0"})
	}
	// Without the NPM users the list would be less strict, unless satisfy any keeps an allow rule (IP only is stricter).
	switch {
	case len(a.Users) > 0 && len(al.Users) == 0 &&
		!(al.Satisfy == "any" && slices.ContainsFunc(al.Rules, func(r hosts.IPRule) bool { return r.Action == "allow" })):
		if p.files.FromAPI {
			// one text: "set the password in npme" next to the block would contradict it
			it.add(SeverityBlocking, "access_list_users_invalid",
				"NPM's API hides access list passwords, so its users cannot be imported; without them the access list would let more clients in than in NPM. Use the database or folder source, or create the access list in npme.")
		} else {
			it.add(SeverityBlocking, "access_list_users_invalid",
				"None of the NPM users can be imported; without them the access list would let more clients in than in NPM.")
		}
	default:
		for _, u := range hidden {
			it.add(SeverityWarning, "user_skipped", "NPM's API hides access list passwords: set the password for %s in npme.", cut(u, 64))
		}
	}
	checked, err := proxy.CheckAccessList(al)
	if err != nil {
		it.add(SeverityBlocking, "invalid", "%s", err.Error())
	} else {
		al = checked
	}
	it.Summary = oneLine(fmt.Sprintf("satisfy %s, %s, %s", al.Satisfy, plural(len(al.Users), "user"), plural(len(al.Rules), "IP rule")), 200)
	if i := slices.IndexFunc(p.ex.AccessLists, func(e hosts.AccessList) bool { return e.Name == name }); i >= 0 {
		// a list with blocking issues is never "exists": that would drop the issues and attach hosts to a list
		// that may grant more than NPM's
		if e := p.ex.AccessLists[i]; !it.blocked() && sameAccessList(e, al) {
			it.exists(e.ID, fmt.Sprintf("access list %q", name))
			return it
		}
		it.add(SeverityBlocking, "name_taken",
			"An access list with this name already exists in npme with different rules or users. Rename one of them.")
	}
	it.settle()
	it.AccessList = &al
	return it
}

const maxNameRunes = 100

// sameAccessList reports whether an existing npme access list grants the same as the mapped one: satisfy, pass auth,
// the IP rules in order and the set of usernames (Ruling 11; a list with other rules must not be reused).
func sameAccessList(e, al hosts.AccessList) bool {
	names := func(us []hosts.BasicUser) []string {
		out := make([]string, 0, len(us))
		for _, u := range us {
			out = append(out, u.Username)
		}
		slices.Sort(out)
		return out
	}
	return e.Satisfy == al.Satisfy && e.PassAuth == al.PassAuth && slices.Equal(e.Rules, al.Rules) &&
		slices.Equal(names(e.Users), names(al.Users))
}

func endsWithDenyAll(rules []hosts.IPRule) bool {
	n := len(rules)
	return n >= 2 && rules[n-2] == hosts.IPRule{Action: "deny", CIDR: "0.0.0.0/0"} && rules[n-1] == hosts.IPRule{Action: "deny", CIDR: "::/0"}
}

func clientCIDR(addr string) (string, bool) {
	if pfx, err := netip.ParsePrefix(addr); err == nil {
		return pfx.Masked().String(), true
	}
	if ip, err := netip.ParseAddr(addr); err == nil && ip.Zone() == "" {
		return netip.PrefixFrom(ip, ip.BitLen()).String(), true
	}
	return "", false
}

// npmTLS are the TLS flags of an NPM host.
type npmTLS struct{ sslForced, http2, hsts, hstsSubdomains bool }

// hostItem finishes a mapped host: existing/overlap checks, certificate, access list, snippets and the service check.
func (p *planner) hostItem(kind string, npmID int, h hosts.Host, certID, aclID int, t npmTLS, snippets []string, it *Item) *Item {
	it.Key, it.Kind, it.NPMID, it.Name, it.Enabled = fmt.Sprintf("%s:%d", kind, npmID), kind, npmID, h.Name, h.Enabled
	if done := p.existingHost(it, h); done {
		return it
	}
	if !h.Enabled {
		it.add(SeverityInfo, "disabled_in_npm", "Disabled in NPM; imported disabled.")
	}

	h.TLS = hosts.TLSOptions{ForceHTTPS: t.sslForced, HTTP2: t.http2, HSTS: t.hsts && t.sslForced}
	h.TLS.HSTSSubdomains = t.hstsSubdomains && h.TLS.HSTS
	certBlocked := false
	if certID > 0 {
		ci := p.certs[certID]
		if ci != nil && ci.kept != nil {
			ci = ci.kept
		}
		switch {
		case ci == nil:
			it.add(SeverityWarning, "certificate_missing",
				"NPM certificate %d does not exist: the host is imported HTTP-only and its TLS options are dropped.", certID)
		case ci.item.Status == StatusExists:
			h.CertificateID = ci.item.ExistingID
		case ci.item.Status == StatusNew:
			h.CertificateID = ci.item.Cert.ID
			it.DependsOn = append(it.DependsOn, ci.key)
		default:
			certBlocked = true
			it.add(SeverityBlocking, "dependency_blocked", "Needs %s, which cannot be imported.", ci.key)
		}
	}
	if h.CertificateID == "" && !certBlocked {
		if certID == 0 && (t.sslForced || t.http2 || t.hsts || t.hstsSubdomains) {
			it.add(SeverityInfo, "tls_without_certificate", "TLS options without a certificate are dropped.")
		}
		h.TLS = hosts.TLSOptions{}
	}
	if aclID > 0 {
		switch li := p.lists[aclID]; {
		case li == nil:
			it.add(SeverityBlocking, "access_list_missing", "NPM access list %d does not exist.", aclID)
		case li.Status == StatusExists:
			h.AccessListID = li.ExistingID
		case li.Status == StatusNew:
			h.AccessListID = li.AccessList.ID
			it.DependsOn = append(it.DependsOn, li.Key)
		default:
			it.add(SeverityBlocking, "dependency_blocked", "Needs %s, which cannot be imported.", li.Key)
		}
	}
	for _, s := range snippets {
		if s != "" {
			it.HasSnippet = true
			snippetIssues(it, s)
		}
	}
	p.overlap(it, h)
	if !it.blocked() {
		checked, err := p.ck.Host(h)
		if err != nil {
			it.add(SeverityBlocking, "invalid", "%s", err.Error())
		} else {
			h = checked
		}
	}
	it.settle()
	if it.Status == StatusNew {
		p.claim(it.Key, h)
	}
	it.Host = &h
	return it
}

// existingHost applies Ruling 11: the same kind and domain set (streams: port, protocol and target) → exists.
func (p *planner) existingHost(it *Item, h hosts.Host) bool {
	doms := normDomains(h.Domains)
	for _, e := range p.ex.Hosts {
		if h.Kind == hosts.KindStream {
			if e.Kind == hosts.KindStream && e.Stream != nil && h.Stream != nil && e.Stream.Port == h.Stream.Port &&
				e.Stream.Protocol == h.Stream.Protocol && e.Stream.ForwardPort == h.Stream.ForwardPort &&
				strings.EqualFold(e.Stream.Host, strings.TrimSpace(h.Stream.Host)) {
				it.exists(e.ID, fmt.Sprintf("host %q", e.Name))
				return true
			}
			continue
		}
		if e.Kind == h.Kind && slices.Equal(normDomains(e.Domains), doms) {
			it.exists(e.ID, fmt.Sprintf("host %q", e.Name))
			return true
		}
	}
	return false
}

// overlap adds domain_taken / port_taken for partial overlaps with npme hosts and earlier hosts of this plan.
func (p *planner) overlap(it *Item, h hosts.Host) {
	if h.Kind == hosts.KindStream {
		if h.Stream == nil || h.Stream.Protocol == "" {
			return
		}
		for _, e := range p.ex.Hosts {
			if e.Kind == hosts.KindStream && e.Stream != nil && e.Stream.Port == h.Stream.Port && protoOverlap(e.Stream.Protocol, h.Stream.Protocol) {
				it.add(SeverityBlocking, "port_taken", "Port %d/%s is already used by npme host %q.", h.Stream.Port, h.Stream.Protocol, e.Name)
				return
			}
		}
		for _, u := range p.ports[h.Stream.Port] {
			if protoOverlap(u.protocol, h.Stream.Protocol) {
				it.add(SeverityBlocking, "port_taken", "Port %d/%s is already used by %s of this import.", h.Stream.Port, h.Stream.Protocol, u.key)
				return
			}
		}
		return
	}
	doms := normDomains(h.Domains)
	for _, e := range p.ex.Hosts {
		for _, d := range normDomains(e.Domains) {
			if slices.Contains(doms, d) {
				it.add(SeverityBlocking, "domain_taken", "Domain %s is already used by npme host %q.", d, e.Name)
				return
			}
		}
	}
	for _, d := range doms {
		if other, ok := p.domains[d]; ok {
			it.add(SeverityBlocking, "domain_taken", "Domain %s is already used by %s of this import.", d, other)
			return
		}
	}
}

func (p *planner) claim(key string, h hosts.Host) {
	if h.Stream != nil {
		p.ports[h.Stream.Port] = append(p.ports[h.Stream.Port], portUse{h.Stream.Protocol, key})
		return
	}
	for _, d := range normDomains(h.Domains) {
		p.domains[d] = key
	}
}

func protoOverlap(a, b string) bool { return a == b || a == "both" || b == "both" }

// locPathRe is a plain location prefix as npme accepts it; anything else (modifiers, regular expressions) is skipped.
var locPathRe = regexp.MustCompile(`^/[A-Za-z0-9._~\-/]*$`)

func (p *planner) proxyHost(ph ProxyHost) *Item {
	it := &Item{}
	cfg := &hosts.ProxyConfig{Scheme: ph.ForwardScheme, Host: ph.ForwardHost, Port: ph.ForwardPort,
		Websockets: ph.Websockets, BlockExploits: ph.BlockExploits, Caching: ph.Caching}
	snippets := []string{ph.AdvancedConfig}
	for _, l := range ph.Locations {
		path := strings.TrimSpace(l.Path)
		switch {
		case l.AccessListID > 0:
			it.add(SeverityBlocking, "location_access_list", "Location %q has its own access list, which npme does not support.", cut(path, 100))
		case !locPathRe.MatchString(path):
			it.add(SeverityWarning, "location_skipped", "Location %q skipped: npme supports only plain path prefixes (no modifiers or regular expressions).", cut(path, 100))
		case path == "/" && l.ForwardPath != "":
			it.add(SeverityBlocking, "location_unsupported", "Location / has a forward path (%s), which npme does not support for the host target.", cut(l.ForwardPath, 100))
		case l.ForwardPath != "":
			it.add(SeverityWarning, "location_skipped", "Location %q skipped: npme does not support a forward path (%s).", cut(path, 100), cut(l.ForwardPath, 100))
		case path == "/":
			cfg.Scheme, cfg.Host, cfg.Port = l.ForwardScheme, l.ForwardHost, l.ForwardPort
			msg := fmt.Sprintf("Location / replaces the host target with %s://%s:%d.", l.ForwardScheme, cut(l.ForwardHost, 100), l.ForwardPort)
			if strings.TrimSpace(l.AdvancedConfig) != "" {
				msg += " Its snippet was dropped."
			}
			it.add(SeverityWarning, "location_root", "%s", msg)
		default:
			cfg.Locations = append(cfg.Locations, hosts.Location{Path: path, Scheme: l.ForwardScheme, Host: l.ForwardHost, Port: l.ForwardPort, Snippet: l.AdvancedConfig})
			snippets = append(snippets, l.AdvancedConfig)
		}
	}
	if ph.TrustForwardedProto {
		it.add(SeverityInfo, "trust_forwarded_proto_ignored", "\"Trust upstream forwarded proto\" is ignored; npme uses proxy profiles instead.")
	}
	h := p.baseHost(hosts.KindProxy, ph.Domains, ph.Enabled, ph.AdvancedConfig, "Proxy host", ph.ID)
	h.Proxy = cfg
	it.Summary = oneLine(fmt.Sprintf("%s → %s://%s:%d", joinDomains(ph.Domains), cfg.Scheme, cfg.Host, cfg.Port), 200)
	return p.hostItem(kindProxyHost, ph.ID, h, ph.CertificateID, ph.AccessListID,
		npmTLS{ph.SSLForced, ph.HTTP2, ph.HSTS, ph.HSTSSubdomains}, snippets, it)
}

func (p *planner) redirection(r RedirectionHost) *Item {
	it := &Item{}
	if r.ForwardCode != 301 && r.ForwardCode != 302 && r.ForwardCode != 307 && r.ForwardCode != 308 {
		it.add(SeverityBlocking, "redirect_code_unsupported", "Redirect code %d is not supported; npme supports 301, 302, 307 and 308.", r.ForwardCode)
	}
	if r.BlockExploits {
		it.add(SeverityWarning, "option_dropped", "\"Block common exploits\" is not available for redirection hosts in npme and is dropped.")
	}
	h := p.baseHost(hosts.KindRedirect, r.Domains, r.Enabled, r.AdvancedConfig, "Redirection host", r.ID)
	h.Redirect = &hosts.RedirectConfig{Scheme: r.ForwardScheme, Domain: r.ForwardDomain, Code: r.ForwardCode, PreservePath: r.PreservePath}
	it.Summary = oneLine(fmt.Sprintf("%s → %s (%d)", joinDomains(r.Domains), r.ForwardDomain, r.ForwardCode), 200)
	return p.hostItem(kindRedirection, r.ID, h, r.CertificateID, 0,
		npmTLS{r.SSLForced, r.HTTP2, r.HSTS, r.HSTSSubdomains}, []string{r.AdvancedConfig}, it)
}

func (p *planner) deadHost(d DeadHost) *Item {
	it := &Item{}
	h := p.baseHost(hosts.KindDead, d.Domains, d.Enabled, d.AdvancedConfig, "404 host", d.ID)
	it.Summary = oneLine(joinDomains(d.Domains)+" → 404", 200)
	return p.hostItem(kindDeadHost, d.ID, h, d.CertificateID, 0,
		npmTLS{d.SSLForced, d.HTTP2, d.HSTS, d.HSTSSubdomains}, []string{d.AdvancedConfig}, it)
}

func (p *planner) stream(s Stream) *Item {
	it := &Item{}
	proto := ""
	switch {
	case s.TCP && s.UDP:
		proto = "both"
	case s.TCP:
		proto = "tcp"
	case s.UDP:
		proto = "udp"
	default:
		it.add(SeverityBlocking, "stream_no_protocol", "The stream forwards neither TCP nor UDP.")
	}
	if s.CertificateID > 0 {
		it.add(SeverityBlocking, "stream_tls_unsupported", "The stream uses TLS (certificate %d), which npme streams do not support.", s.CertificateID)
	}
	h := hosts.Host{ID: p.newID(), Name: fmt.Sprintf("Stream %d", s.IncomingPort), Kind: hosts.KindStream, Enabled: s.Enabled,
		Network: hosts.NetworkPolicy{Mode: "everyone"},
		Stream:  &hosts.StreamConfig{Port: s.IncomingPort, Protocol: proto, Host: s.ForwardHost, ForwardPort: s.ForwardPort}}
	label := proto
	if proto == "both" {
		label = "tcp+udp"
	}
	it.Summary = oneLine(fmt.Sprintf("%d/%s → %s:%d", s.IncomingPort, label, s.ForwardHost, s.ForwardPort), 200)
	return p.hostItem(kindStream, s.ID, h, 0, 0, npmTLS{}, nil, it)
}

// baseHost sets the Ruling 13 defaults: name = first domain as written, network everyone, all proxy profiles,
// global privacy.
func (p *planner) baseHost(kind hosts.Kind, domains []string, enabled bool, snippet, label string, npmID int) hosts.Host {
	name := ""
	if len(domains) > 0 {
		name = cleanName(domains[0])
	}
	if name == "" {
		name = fmt.Sprintf("%s %d", label, npmID)
	}
	return hosts.Host{ID: p.newID(), Name: name, Kind: kind, Enabled: enabled, Domains: slices.Clone(domains),
		Snippet: snippet, Network: hosts.NetworkPolicy{Mode: "everyone"}}
}

var (
	snippetPathRe = regexp.MustCompile(`/data/|/etc/letsencrypt|conf\.d/include`)
	snippetVarRe  = regexp.MustCompile(`\$\{?(?:forward_scheme|server|port)\b`)
	snippetLocRe  = regexp.MustCompile(`\blocation\s+(?:=\s*)?/\s*\{`)
)

func snippetIssues(it *Item, s string) {
	for line := range strings.Lines(s) {
		if snippetPathRe.MatchString(line) {
			it.add(SeverityWarning, "snippet_npm_path", "The snippet refers to an NPM path that does not exist in npme: %s", cut(strings.TrimSpace(line), 200))
			break
		}
	}
	if m := snippetVarRe.FindString(s); m != "" {
		it.add(SeverityWarning, "snippet_npm_variables", "The snippet uses %s, an NPM variable that npme does not set.", m)
	}
	if snippetLocRe.MatchString(s) {
		it.add(SeverityWarning, "snippet_default_location", "The snippet defines location /, which npme already defines; nginx will reject the duplicate.")
	}
}

// ---- helpers ----

// normDomains returns the domains as npme stores them (lowercase punycode), sorted and deduplicated.
func normDomains(ds []string) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		n, err := hosts.NormalizeDomain("domain", d)
		if err != nil {
			n = strings.ToLower(strings.TrimSpace(d))
		}
		out = append(out, n)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func joinDomains(ds []string) string {
	switch len(ds) {
	case 0:
		return "(no domains)"
	case 1, 2:
		return strings.Join(ds, ", ")
	}
	return fmt.Sprintf("%s, %s (+%d)", ds[0], ds[1], len(ds)-2)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// cleanName replaces control characters with spaces, trims and cuts to 100 characters.
func cleanName(s string) string {
	return cut(strings.TrimSpace(noControl(s)), maxNameRunes)
}

func noControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

// oneLine makes s a single line of at most n characters.
func oneLine(s string, n int) string { return cut(noControl(s), n) }

func cut(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return strings.TrimSpace(string([]rune(s)[:n]))
}

// reason is the reason of a validation error without its field path, or the error text.
func reason(err error) string {
	var v *hosts.ValidationError
	if errors.As(err, &v) {
		return v.Reason
	}
	return err.Error()
}

func validEmail(e string) string {
	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e || len(e) > 254 {
		return ""
	}
	return e
}

// scrubValues removes credential values from an error text (the service already does; this is a second guard).
func scrubValues(s string, values map[string]string) string {
	for _, v := range values {
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, "***")
		}
	}
	return s
}
