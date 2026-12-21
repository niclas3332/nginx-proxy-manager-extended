// Package dnscheck tells whether the domains of a host point to this instance: it looks up their A/AAAA records with
// the resolver of this instance, compares them with the public addresses of the instance, recognizes Cloudflare's
// proxy ranges and Cloudflare nameservers and, with a linked Cloudflare DNS credential, reads the zone's records
// through the Cloudflare API (read-only) to see the origin behind a proxied record.
package dnscheck

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/cfapi"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// Verdicts of one domain.
const (
	// PointsHere: a record equals a public address of this instance.
	PointsHere = "points_here"
	// Proxied: every record is in a known proxy range (Cloudflare); the origin behind it is not visible in DNS.
	Proxied = "proxied"
	// Elsewhere: the records point to other addresses.
	Elsewhere = "elsewhere"
	// Resolves: the domain has records, but no public address of this instance is known to compare them with.
	Resolves = "resolves"
	// None: the domain has no A or AAAA record.
	None = "none"
	// Failed: the lookup failed (timeout, server failure).
	Failed = "error"
	// Invalid: the value is not a domain name.
	Invalid = "invalid"
)

// LookupTimeout bounds every single DNS lookup.
const LookupTimeout = 3 * time.Second

// MaxDomains is the most domains one check takes.
const MaxDomains = 20

// Resolver is the part of *net.Resolver the check uses.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
}

// Result is the check of one domain.
type Result struct {
	Domain string
	// Checked is the name that was looked up: the domain, or for a wildcard domain a random name below it.
	Checked string
	Verdict string
	// Records are the A/AAAA addresses DNS answers (with Cloudflare: the origin addresses of the zone's records).
	Records []string
	// Other are the records that do not point here when the verdict is points_here (e.g. an old AAAA record).
	Other []string
	// Error is a short reason for the verdict error (never a server address).
	Error string
	// Nameservers is "cloudflare" when the registrable domain's NS records are Cloudflare's, else "".
	Nameservers string
	// Zone is the zone of the domain: the longest label suffix with NS records (a delegated sub-zone wins), else the
	// registrable domain.
	Zone string
	// Source is "dns" or "cloudflare_api" (the records came from the Cloudflare API).
	Source string
	// CloudflareProxied is true when the Cloudflare API reports the record as proxied.
	CloudflareProxied bool
	// CloudflareError is why the Cloudflare API could not be used for this domain ("" = not tried or fine).
	CloudflareError string
}

// Checker runs checks. Zero values: the system resolver, no Cloudflare lookups.
type Checker struct {
	Resolver Resolver
	// Cloudflare reads records through the Cloudflare API; nil = DNS only.
	Cloudflare *Cloudflare
}

// cfRanges are the embedded Cloudflare prefixes.
var cfRanges = sync.OnceValue(func() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(hosts.CloudflareRanges))
	for _, s := range hosts.CloudflareRanges {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
})

// InCloudflare reports whether a is in one of Cloudflare's published ranges.
func InCloudflare(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range cfRanges() {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Public reports whether a is a public unicast address (not loopback, private, ULA, link-local, CGNAT, multicast or
// unspecified).
func Public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}

// PublicOnly returns the public addresses of list, canonical, distinct and sorted; values that do not parse are dropped.
func PublicOnly(list []string) []string {
	var out []string
	for _, s := range list {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || !Public(a) {
			continue
		}
		out = append(out, a.WithZone("").Unmap().String())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Zone returns the registrable domain of name ("" for a single label, an address or a public suffix).
func Zone(name string) string {
	name = strings.TrimPrefix(name, "*.")
	d, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil || !strings.Contains(d, ".") {
		return ""
	}
	return d
}

// normalize returns the lowercased domain without a trailing dot, or "" when it is not a host name (a wildcard is
// allowed as the first label only).
func normalize(d string) string {
	d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	if d == "" || len(d) > 253 || !strings.Contains(d, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return ""
	}
	for i, l := range strings.Split(d, ".") {
		if l == "*" && i == 0 {
			continue
		}
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return ""
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return ""
			}
		}
	}
	return d
}

func (c *Checker) resolver() Resolver {
	if c.Resolver != nil {
		return c.Resolver
	}
	return net.DefaultResolver
}

// Check checks every domain (at most MaxDomains; the caller enforces it) against the public addresses here of this
// instance. Domains are checked in parallel; the results keep the order of domains.
func (c *Checker) Check(ctx context.Context, domains []string, here []string) []Result {
	hereSet := map[netip.Addr]bool{}
	for _, s := range PublicOnly(here) {
		hereSet[netip.MustParseAddr(s)] = true
	}
	out := make([]Result, len(domains))
	for i, raw := range domains {
		out[i].Domain = raw
		if normalize(raw) == "" {
			out[i].Verdict = Invalid
			out[i].Error = "not a domain name"
		}
	}
	// per domain: its zone and nameservers first (shared lookups), then the records
	ns := &nsCache{m: map[string]*nsEntry{}}
	var wg sync.WaitGroup
	for i := range out {
		if out[i].Verdict == Invalid {
			continue
		}
		wg.Go(func() {
			r := &out[i]
			d := normalize(r.Domain)
			r.Zone = Zone(d)
			for _, cand := range cfapi.ZoneCandidates(d) {
				if found, cf := c.nameservers(ctx, ns, cand); found {
					r.Zone = cand
					if cf {
						r.Nameservers = "cloudflare"
					}
					break
				}
			}
			c.checkOne(ctx, r, hereSet)
		})
	}
	wg.Wait()
	return out
}

// nsCache shares the NS lookups of one check between its domains.
type nsCache struct {
	mu sync.Mutex
	m  map[string]*nsEntry
}

type nsEntry struct {
	once        sync.Once
	found, cfNS bool
}

// nameservers reports whether name has NS records (it is a zone) and whether all of them are Cloudflare's
// (*.ns.cloudflare.com).
func (c *Checker) nameservers(ctx context.Context, cache *nsCache, name string) (found, cloudflare bool) {
	cache.mu.Lock()
	e := cache.m[name]
	if e == nil {
		e = &nsEntry{}
		cache.m[name] = e
	}
	cache.mu.Unlock()
	e.once.Do(func() {
		lctx, cancel := context.WithTimeout(ctx, LookupTimeout)
		defer cancel()
		ns, err := c.resolver().LookupNS(lctx, name)
		if err != nil || len(ns) == 0 {
			return
		}
		e.found, e.cfNS = true, true
		for _, n := range ns {
			if !strings.HasSuffix(strings.ToLower(strings.TrimSuffix(n.Host, ".")), ".ns.cloudflare.com") {
				e.cfNS = false
			}
		}
	})
	return e.found, e.cfNS
}

// randomLabel returns a label that no one has a record for (wildcard domains are checked with it).
func randomLabel() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "npme-check-" + hex.EncodeToString(b)
}

func (c *Checker) checkOne(ctx context.Context, r *Result, here map[netip.Addr]bool) {
	d := normalize(r.Domain)
	r.Checked = d
	if strings.HasPrefix(d, "*.") {
		r.Checked = randomLabel() + d[1:]
	}
	r.Source = "dns"
	if r.Nameservers == "cloudflare" && c.Cloudflare != nil && c.Cloudflare.Linked() {
		recs, proxied, err := c.Cloudflare.Records(ctx, d, r.Zone, c.resolver())
		switch {
		case err != nil:
			r.CloudflareError = err.Error()
		default:
			r.Source, r.CloudflareProxied = "cloudflare_api", proxied
			judge(r, recs, nil, here, false)
			return
		}
	}
	addrs, err := c.lookup(ctx, r.Checked)
	judge(r, addrs, err, here, true)
}

// lookup returns the A and AAAA addresses of name. A missing name or missing records are no error; err is set only
// when no family answered and at least one lookup failed otherwise.
func (c *Checker) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	var (
		mu   sync.Mutex
		all  []netip.Addr
		errs []error
		wg   sync.WaitGroup
	)
	for _, network := range []string{"ip4", "ip6"} {
		wg.Go(func() {
			lctx, cancel := context.WithTimeout(ctx, LookupTimeout)
			defer cancel()
			a, err := c.resolver().LookupNetIP(lctx, network, name)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				var de *net.DNSError
				if errors.As(err, &de) && de.IsNotFound {
					return
				}
				errs = append(errs, err)
				return
			}
			all = append(all, a...)
		})
	}
	wg.Wait()
	if len(all) == 0 && len(errs) > 0 {
		var de *net.DNSError
		if errors.As(errs[0], &de) && de.IsTimeout || errors.Is(errs[0], context.DeadlineExceeded) {
			return nil, errors.New("the DNS lookup timed out")
		}
		return nil, errors.New("the DNS lookup failed")
	}
	return all, nil
}

// judge sets records and the verdict of r. proxyRanges: records all in Cloudflare's ranges are "proxied" (DNS
// answers); records from the Cloudflare API are origin addresses, so they are judged as they are.
func judge(r *Result, addrs []netip.Addr, err error, here map[netip.Addr]bool, proxyRanges bool) {
	seen := map[netip.Addr]bool{}
	var list []netip.Addr
	for _, a := range addrs {
		a = a.WithZone("").Unmap()
		if a.IsValid() && !seen[a] {
			seen[a] = true
			list = append(list, a)
		}
	}
	slices.SortFunc(list, func(a, b netip.Addr) int { return a.Compare(b) })
	r.Records = make([]string, len(list))
	for i, a := range list {
		r.Records[i] = a.String()
	}
	if err != nil {
		r.Verdict, r.Error = Failed, err.Error()
		return
	}
	if len(list) == 0 {
		r.Verdict = None
		return
	}
	var hit bool
	var other []string
	cf := true
	for _, a := range list {
		if here[a] {
			hit = true
		} else {
			other = append(other, a.String())
		}
		cf = cf && InCloudflare(a)
	}
	switch {
	case hit:
		r.Verdict = PointsHere
		r.Other = other
	case proxyRanges && cf:
		r.Verdict = Proxied
	case len(here) == 0:
		r.Verdict = Resolves
	default:
		r.Verdict = Elsewhere
	}
}
