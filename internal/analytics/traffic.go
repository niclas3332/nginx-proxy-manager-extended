package analytics

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
)

// Traffic classes of a request (an_requests.traffic and the rollup key column traffic). Precedence when several fit:
// honeypot, check, own, special, remote.
const (
	TrafficRemote   = 0 // every other request; rows stored before analytics migration 6
	TrafficSpecial  = 1 // loopback, RFC 1918, fc00::/7, 169.254.0.0/16, fe80::/10, 100.64.0.0/10
	TrafficOwn      = 2 // an address of the own set (scanner never-block own addresses + the analytics own list)
	TrafficCheck    = 3 // npme's own checks: User-Agent npme-uptime/<version> or npme-health
	TrafficHoneypot = 4 // a request to a honeypot host: never hidden, counts as remote (Ruling R20)
)

var trafficNames = [...]string{"remote", "special", "own", "check", "honeypot"}

// TrafficName returns the API name of a traffic class ("remote" for an unknown class).
func TrafficName(c int) string {
	if c > 0 && c < len(trafficNames) {
		return trafficNames[c]
	}
	return trafficNames[0]
}

// trafficClass returns the class of an API name; "" and unknown names are TrafficRemote.
func trafficClass(name string) int {
	if i := slices.Index(trafficNames[:], name); i > 0 {
		return i
	}
	return TrafficRemote
}

// Block classes of a request (an_requests.blocked, rollup key column blocked): which check refused it.
const (
	BlockNone        = 0
	BlockScanner     = 1  // log blk scanner
	BlockCrowdSec    = 2  // log blk crowdsec
	BlockUA          = 3  // log blk ua
	BlockRate        = 4  // log blk rate
	BlockConn        = 5  // log blk conn
	BlockAppSec      = 6  // log blk appsec
	BlockCaptcha     = 7  // log blk captcha
	BlockDeny        = 8  // 403 without upstream and without a blk marker on a host with a network or an access list
	BlockMisdirected = 9  // 421, or a request to the default server
	BlockHoneypot    = 10 // a request to a honeypot host
)

var blockNames = [...]string{"", BlockedScanner, BlockedCrowdSec, BlockedUA, BlockedRate, BlockedConn, BlockedAppSec, BlockedCaptcha,
	"deny", "misdirected", "honeypot"}

// BlockName returns the API name of a block class ("" for BlockNone and unknown classes).
func BlockName(c int) string {
	if c > 0 && c < len(blockNames) {
		return blockNames[c]
	}
	return ""
}

// Scanner rules of a per-request hit (an_requests.rule, rollup key column rule). many_404s, host_sweep and rate_limit
// are rules of an address, never of one request (Ruling R35).
const (
	RuleNone          = 0
	RuleAttackPaths   = 1
	RuleDefaultServer = 2
	RuleNoUserAgent   = 3
	RuleUserAgents    = 4
	RuleHoneypot      = 5
)

var ruleNames = [...]string{"", "attack_paths", "default_server", "no_user_agent", "user_agents", "honeypot"}

// RuleName returns the API name (the scanner rule ID) of a rule code ("" for RuleNone and unknown codes).
func RuleName(c int) string {
	if c > 0 && c < len(ruleNames) {
		return ruleNames[c]
	}
	return ""
}

// cgnat is 100.64.0.0/10 (shared address space), the one special range netip has no method for.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// specialAddr reports whether a is loopback, private (RFC 1918, fc00::/7), link-local (169.254.0.0/16, fe80::/10) or
// shared address space (100.64.0.0/10). IPv4-mapped IPv6 is unmapped first.
func specialAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// checkAgent reports whether ua is one of npme's own checks (uptime probes, app health checks).
func checkAgent(ua string) bool {
	return strings.HasPrefix(ua, "npme-uptime/") || strings.HasPrefix(ua, "npme-health")
}

// addrTraffic is the class of a client address alone: own, special or remote.
func addrTraffic(a netip.Addr, own []netip.Prefix) int {
	a = a.Unmap()
	for _, p := range own {
		if p.Contains(a) {
			return TrafficOwn
		}
	}
	if specialAddr(a) {
		return TrafficSpecial
	}
	return TrafficRemote
}

// Classify sets r.Traffic and r.BlockClass from the full client address (before privacy), the User-Agent, the log
// field blk and the host of the request in s (nil = no host known). own are the own prefixes.
func Classify(r *Request, s *Snapshot, own []netip.Prefix) {
	var info HostInfo
	known := false
	if s != nil && r.HostID != "" {
		info, known = s.Hosts[r.HostID]
	}
	switch {
	case known && info.Honeypot:
		r.Traffic = TrafficHoneypot
	case checkAgent(r.UA):
		r.Traffic = TrafficCheck
	default:
		r.Traffic = addrTraffic(r.IP, own)
	}

	r.BlockClass = BlockNone
	if r.Blocked != "" {
		if i := slices.Index(blockNames[:BlockDeny], r.Blocked); i > 0 {
			r.BlockClass = i
		}
		return
	}
	switch {
	case known && info.Honeypot:
		r.BlockClass = BlockHoneypot
	case r.Status == 421 || r.HostID == "":
		r.BlockClass = BlockMisdirected
	case r.Status == 403 && r.UpstreamAddr == "" && r.UpstreamStatus == 0 && known && info.Restricted:
		r.BlockClass = BlockDeny
	}
}

// TrafficFilter turns the API parameter traffic into the classes of Filter.Traffic: "" = the classes s does not hide,
// all, remote (remote and honeypot), local (special, own, check). nil = every class. hidden reports whether some class
// is left out. Another value is a *hosts.ValidationError for field traffic.
func TrafficFilter(param string, s Settings) (classes []int, hidden bool, err error) {
	switch param {
	case "":
		classes = []int{TrafficRemote}
		if !s.Hide.Special {
			classes = append(classes, TrafficSpecial)
		}
		if !s.Hide.Own {
			classes = append(classes, TrafficOwn)
		}
		if !s.Hide.Checks {
			classes = append(classes, TrafficCheck)
		}
		classes = append(classes, TrafficHoneypot)
		if len(classes) == len(trafficNames) {
			return nil, false, nil
		}
		return classes, true, nil
	case "all":
		return nil, false, nil
	case "remote":
		return []int{TrafficRemote, TrafficHoneypot}, true, nil
	case "local":
		return []int{TrafficSpecial, TrafficOwn, TrafficCheck}, true, nil
	}
	return nil, false, &hosts.ValidationError{Field: "traffic", Reason: "must be empty, all, remote or local"}
}

// NormalizeOwnExtra returns the canonical form of the analytics own list: an address becomes /32 or /128, a CIDR must
// not have host bits (IPv4-mapped forms are unmapped), anything else must be a host name (hostwatch.NormalizeName);
// duplicates are dropped, the first order kept. At most 100 entries and 20 host names. Errors are
// *hosts.ValidationError with field own_extra[i] (an entry) or own_extra (too many). nil gives an empty list.
func NormalizeOwnExtra(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	names := 0
	for i, v := range in {
		field := fmt.Sprintf("own_extra[%d]", i)
		v = strings.TrimSpace(v)
		var entry string
		if a, err := netip.ParseAddr(v); err == nil {
			if a.Zone() != "" {
				return nil, &hosts.ValidationError{Field: field, Reason: "must not have a zone"}
			}
			a = a.Unmap()
			entry = netip.PrefixFrom(a, a.BitLen()).String()
		} else if p, err := netip.ParsePrefix(v); err == nil {
			if p != p.Masked() {
				return nil, &hosts.ValidationError{Field: field, Reason: "the CIDR must not have host bits set, e.g. " + p.Masked().String()}
			}
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			entry = p.String()
		} else {
			n, err := hostwatch.NormalizeName(v)
			if err != nil {
				return nil, &hosts.ValidationError{Field: field, Reason: "must be an IP address, a CIDR or a host name: " + err.Error()}
			}
			entry = n
		}
		if slices.Contains(out, entry) {
			continue
		}
		if _, err := netip.ParsePrefix(entry); err != nil {
			names++
		}
		out = append(out, entry)
	}
	if len(out) > MaxOwnExtra {
		return nil, &hosts.ValidationError{Field: "own_extra", Reason: fmt.Sprintf("at most %d entries", MaxOwnExtra)}
	}
	if names > MaxOwnExtraHosts {
		return nil, &hosts.ValidationError{Field: "own_extra", Reason: fmt.Sprintf("at most %d host names", MaxOwnExtraHosts)}
	}
	return out, nil
}

// splitOwnExtra splits a normalized own list into its prefixes and its host names.
func splitOwnExtra(list []string) (prefixes []netip.Prefix, names []string) {
	for _, e := range list {
		if p, err := netip.ParsePrefix(e); err == nil {
			prefixes = append(prefixes, p)
		} else {
			names = append(names, e)
		}
	}
	return prefixes, names
}

// hostwatchOwner is the host watcher owner of the analytics own host names.
const hostwatchOwner = "analytics.own"

// ownSources are what Service.RefreshOwn builds the own set of.
type ownSources struct {
	mu      sync.Mutex // serializes RefreshOwn
	base    func() []netip.Prefix
	watcher *hostwatch.Watcher
	print   string // ownFingerprint of the set handed to the pipeline last
}

// SetOwnSources sets the sources of the own set: base (the scanner's own never-block addresses, nil = none) and the
// host watcher that resolves the host names of the own list (nil = host names protect nothing), and builds the set.
// Call RefreshOwn after base changed or the watcher got new answers.
func (s *Service) SetOwnSources(base func() []netip.Prefix, w *hostwatch.Watcher) {
	s.own.mu.Lock()
	s.own.base, s.own.watcher = base, w
	s.own.mu.Unlock()
	s.RefreshOwn()
}

// RefreshOwn builds the own set again: the base prefixes, the CIDRs of the own list and the resolved addresses of its
// host names, and hands it to the pipeline (SetOwn). It hands the host names to the watcher. When the set changed (and
// at the first call), it queues the relabel of stored requests (Jobs.RelabelOwn). It never blocks.
func (s *Service) RefreshOwn() {
	s.own.mu.Lock()
	defer s.own.mu.Unlock()
	prefixes, names := splitOwnExtra(s.Settings().OwnExtra)
	if s.own.base != nil {
		prefixes = append(prefixes, s.own.base()...)
	}
	if w := s.own.watcher; w != nil {
		w.Set(hostwatchOwner, names)
		for _, n := range names {
			for _, a := range w.Get(n).Addrs {
				prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	s.p.SetOwn(prefixes)
	if fp := ownFingerprint(s.p.Own()); fp != s.own.print {
		s.own.print = fp
		select {
		case s.ownKick <- struct{}{}:
		default:
		}
	}
}

// SetOwn swaps the own prefixes the pipeline classifies requests with (TrafficOwn). The pipeline keeps a copy.
func (p *Pipeline) SetOwn(prefixes []netip.Prefix) {
	own := make([]netip.Prefix, 0, len(prefixes))
	for _, x := range prefixes {
		if x.IsValid() {
			x = x.Masked()
			if x.Addr().Is4In6() && x.Bits() >= 96 {
				x = netip.PrefixFrom(x.Addr().Unmap(), x.Bits()-96)
			}
			if !slices.Contains(own, x) {
				own = append(own, x)
			}
		}
	}
	p.own.Store(&own)
}

// Own returns the own prefixes of the pipeline.
func (p *Pipeline) Own() []netip.Prefix {
	if o := p.own.Load(); o != nil {
		return *o
	}
	return nil
}
