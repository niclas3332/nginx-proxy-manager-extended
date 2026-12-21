package api

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/netip"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/threats"
)

// Threats page (F6 Task 20): get-threats, list-threat-addresses and get-threat-address. They need logs:read and
// analytics:read on all resources and answer 503 analytics_unavailable without analytics storage.

type ThreatsRangeParam struct {
	Range string `query:"range" enum:"24h,7d,30d" default:"24h" doc:"Range ending now: 24h and 7d in hour buckets, 30d in day buckets (UTC)"`
}

// AddrSaltParam is the salt of the keyed address hashes (get-threats, get-honeypot-stats).
type AddrSaltParam struct {
	Salt string `query:"salt" maxLength:"128" doc:"Hex key (16 to 64 bytes) for address_hashes: each address is hashed with HMAC-SHA256 under it. Send the same random salt to every instance to count an address seen on several instances once. Without salt the answer has no address_hashes; a shorter or invalid salt is 422 invalid_input"`
}

type threatsInput struct {
	AnalyticsFilterParams
	ThreatsRangeParam
	AddrSaltParam
}

type threatsKPIsBody struct {
	Rejected          int64    `json:"rejected" doc:"Requests npme refused on purpose (every blocked class)"`
	RejectedShare     float64  `json:"rejected_share" doc:"rejected / requests (0..1)"`
	RejectedAddresses *int64   `json:"rejected_addresses" nullable:"true" doc:"Distinct full addresses with a refused request (raw rows); null when the range starts before the raw retention"`
	DetectedAddresses *int64   `json:"detected_addresses" nullable:"true" doc:"Distinct addresses with a rule hit (raw rows) or a many_404s, host_sweep or rate_limit block; null when the range starts before the raw retention"`
	WatchedNow        int64    `json:"watched_now" doc:"Addresses on the scanner's watch list now (a scored request in the window)"`
	DetectionRate     *float64 `json:"detection_rate" nullable:"true" doc:"detected_addresses / all distinct full addresses of the range (0..1); null when the range starts before the raw retention or has no address"`
}

type threatsPointBody struct {
	T     int64 `json:"t" doc:"Bucket start (unix ms)"`
	Count int64 `json:"count"`
}

type threatsSeriesBody struct {
	Class  string             `json:"class" doc:"Block class: scanner, crowdsec, ua, rate, conn, appsec, captcha, deny, misdirected or honeypot (filter blocked:is:<class>)"`
	Total  int64              `json:"total"`
	Points []threatsPointBody `json:"points" doc:"Every bucket of the range, also empty ones"`
}

type threatsBucketBody struct {
	T        int64 `json:"t" doc:"Bucket start (unix ms)"`
	Requests int64 `json:"requests"`
	Rejected int64 `json:"rejected"`
	RuleHits int64 `json:"rule_hits" doc:"Requests with a rule hit"`
}

type threatsRuleBody struct {
	Rule      string `json:"rule" doc:"attack_paths, default_server, no_user_agent, user_agents, honeypot (request rules, filter rule:is:<rule>), many_404s, host_sweep or rate_limit (address rules, from the blocks)"`
	Addresses int64  `json:"addresses" doc:"Distinct addresses"`
}

type threatsFunnelBody struct {
	Detected                     int64  `json:"detected" doc:"Addresses with a rule hit or an address-rule block"`
	Watched                      int64  `json:"watched" doc:"Detected addresses on the watch list now"`
	Blocked                      int64  `json:"blocked" doc:"Addresses npme blocked in the range (reasons rule:*, auto, honeypot:*; single addresses; copies of fleet blocks count only on the instance that made the block)"`
	Pushed                       int64  `json:"pushed" doc:"Blocked addresses with a CrowdSec decision of origin class npme that lasted until the block or later"`
	Banned                       int64  `json:"banned" doc:"Blocked addresses with any CrowdSec decision that lasted until the block or later"`
	CameBack                     int64  `json:"came_back" doc:"Blocked addresses with a request after one of their blocks ended"`
	KnownToCrowdSecBefore        int64  `json:"known_to_crowdsec_before" doc:"Blocked addresses with a CrowdSec decision that started before their first block of the range"`
	MedianFirstHitToBlockSeconds *int64 `json:"median_first_hit_to_block_seconds" nullable:"true" doc:"Median time from the first rule hit of the range to the first block; null without such an address"`
	RepeatOffenders              int64  `json:"repeat_offenders" doc:"Addresses blocked at least twice in the range"`
}

type threatsHostBody struct {
	HostID   string `json:"host_id" doc:"Host ID; _ is the default server"`
	Requests int64  `json:"requests"`
	Rejected int64  `json:"rejected"`
	RuleHits int64  `json:"rule_hits"`
}

type threatsCountryBody struct {
	Country  string `json:"country" doc:"ISO 3166-1 alpha-2 code; empty when unknown"`
	Requests int64  `json:"requests"`
	Rejected int64  `json:"rejected"`
	RuleHits int64  `json:"rule_hits"`
}

type threatsTopItemBody struct {
	Key      string `json:"key" doc:"ASN (decimal), path or user agent"`
	Label    string `json:"label" doc:"The ASN organization for asns, else the key"`
	Requests int64  `json:"requests" doc:"Refused or rule-hit requests"`
}

type threatsTopBody struct {
	Hosts      []threatsHostBody    `json:"hosts" doc:"Top 10 hosts by refused requests plus rule hits (rollups)"`
	Countries  []threatsCountryBody `json:"countries" doc:"Top 10 countries by refused requests plus rule hits (rollups)"`
	ASNs       []threatsTopItemBody `json:"asns" nullable:"true" doc:"Top 10 autonomous systems of refused or rule-hit requests (raw rows); null beyond the raw retention"`
	Paths      []threatsTopItemBody `json:"paths" nullable:"true" doc:"Top 10 paths of refused or rule-hit requests (raw rows); null beyond the raw retention"`
	UserAgents []threatsTopItemBody `json:"user_agents" nullable:"true" doc:"Top 10 user agents of refused or rule-hit requests (raw rows); null beyond the raw retention"`
	Rules      []threatsRuleBody    `json:"rules" doc:"Rules by distinct addresses (empty beyond the raw retention)"`
}

type threatsOutput struct {
	Body struct {
		Range         string              `json:"range"`
		From          int64               `json:"from" doc:"Start of the range read: the range start aligned down to the step (unix ms)"`
		To            int64               `json:"to" doc:"End of the range (unix ms, exclusive)"`
		Step          string              `json:"step" enum:"hour,day"`
		Source        string              `json:"source" enum:"rollup,raw" doc:"rollup (the counts come from the hour or day rollups, also beyond the raw retention) or raw (a raw-only filter)"`
		Raw           bool                `json:"raw" doc:"true when the range lies inside the raw retention: the address numbers, the funnel and the raw top lists are set"`
		Hidden        bool                `json:"hidden,omitempty" doc:"true when some traffic class was left out (see the traffic parameter)"`
		Requests      int64               `json:"requests"`
		KPIs          threatsKPIsBody     `json:"kpis"`
		Buckets       []threatsBucketBody `json:"buckets" doc:"Requests, refused requests and rule hits of every bucket"`
		Rejections    []threatsSeriesBody `json:"rejections" doc:"Refused requests per bucket by block class (classes with requests only)"`
		Detection     []threatsRuleBody   `json:"detection" nullable:"true" doc:"Distinct addresses per rule; null beyond the raw retention"`
		Funnel        *threatsFunnelBody  `json:"funnel,omitempty" doc:"Block conversion at address level; absent beyond the raw retention (see funnel_note)"`
		FunnelNote    string              `json:"funnel_note,omitempty" doc:"Why funnel is absent"`
		FunnelSampled bool                `json:"funnel_sampled" doc:"true when more than 10 000 blocks were created in the range: the newest 10 000 were joined"`
		Top           threatsTopBody      `json:"top"`
		AddressHashes *threatsHashesBody  `json:"address_hashes,omitempty" doc:"Only with salt: the addresses as keyed hashes, so a fleet view that sends one salt to every instance counts an address seen on several instances once (refused and detected addresses, watched, every funnel step, detection by rule). Beyond the raw retention only the watched addresses"`
	}
}

type threatsHashesBody struct {
	Addresses int64             `json:"addresses" doc:"All distinct addresses of the range (the base of detection_rate); 0 beyond the raw retention"`
	Items     []threatsHashBody `json:"items" doc:"The refused, detected, watched and blocked addresses first (most refused requests plus rule hits first), then the others by requests; at most 10 000"`
	More      bool              `json:"more" doc:"More than 10 000 addresses: the rest is left out of items"`
}

type threatsHashBody struct {
	Hash                  string   `json:"hash" doc:"The first 8 bytes of HMAC-SHA256 under salt of the stored full address (or of the range of an address-rule range block), hex"`
	Requests              int64    `json:"requests,omitempty" doc:"Its requests in the range (raw rows)"`
	RefusedRequests       int64    `json:"refused_requests,omitempty" doc:"Its refused requests; > 0 = a refused address"`
	RuleHits              int64    `json:"rule_hits,omitempty" doc:"Its requests with a rule hit"`
	LastSeen              int64    `json:"last_seen,omitempty" doc:"Its last request (unix ms)"`
	Rules                 []string `json:"rules,omitempty" doc:"The rules that detected it (request rules from the raw rows, address rules from the blocks); not empty = a detected address"`
	Watched               bool     `json:"watched,omitempty" doc:"On the scanner's watch list now"`
	Blocks                int64    `json:"blocks,omitempty" doc:"Its npme blocks of the range (funnel: blocked by npme; 2 or more = a repeat offender)"`
	Pushed                bool     `json:"pushed,omitempty" doc:"Funnel: pushed to CrowdSec"`
	Banned                bool     `json:"banned,omitempty" doc:"Funnel: banned by CrowdSec"`
	CameBack              bool     `json:"came_back,omitempty" doc:"Funnel: came back after a block ended"`
	KnownToCrowdSecBefore bool     `json:"known_to_crowdsec_before,omitempty" doc:"Funnel: known to CrowdSec before its first block of the range"`
}

type threatAddressesInput struct {
	AnalyticsFilterParams
	ThreatsRangeParam
	Limit int `query:"limit" default:"100" minimum:"1" maximum:"500" doc:"Maximum number of addresses"`
}

type threatAddressBody struct {
	IP        string `json:"ip"`
	Requests  int64  `json:"requests"`
	Rejected  int64  `json:"rejected"`
	RuleHits  int64  `json:"rule_hits"`
	FirstSeen int64  `json:"first_seen" doc:"Unix ms"`
	LastSeen  int64  `json:"last_seen" doc:"Unix ms"`
	Country   string `json:"country"`
	ASN       int64  `json:"asn" doc:"0 = unknown"`
	ASNOrg    string `json:"asn_org"`
}

type threatAddressesOutput struct {
	Body struct {
		Range string              `json:"range"`
		From  int64               `json:"from" doc:"Start of the rows read (unix ms): the range start, or the start of the raw retention when that is later"`
		To    int64               `json:"to"`
		Items []threatAddressBody `json:"items" doc:"Ordered by refused requests plus rule hits, then requests"`
	}
}

type threatAddressInput struct {
	ThreatsRangeParam
	IP string `path:"ip" maxLength:"64" example:"203.0.113.9" doc:"The address (URL-escaped)"`
}

type threatProfilePointBody struct {
	T        int64            `json:"t" doc:"Bucket start (unix ms)"`
	Requests int64            `json:"requests"`
	Rejected map[string]int64 `json:"rejected" doc:"Refused requests by block class"`
	Rules    map[string]int64 `json:"rules" doc:"Rule hits by rule"`
}

type threatProfileBlockBody struct {
	ID         string `json:"id"`
	Kind       string `json:"kind" enum:"scanner,fleet" doc:"fleet: a copy of a fleet block (reason fleet:<…>)"`
	Target     string `json:"target" doc:"The blocked address or range"`
	Reason     string `json:"reason" doc:"manual, auto, rule:<rule>, honeypot:<domain> or fleet:<…>"`
	CreatedAt  int64  `json:"created_at" doc:"Unix ms"`
	ExpiresAt  int64  `json:"expires_at" doc:"Unix ms; 0 = until unblocked"`
	ReleasedAt int64  `json:"released_at" doc:"Unix ms; 0 = not released"`
	ReleasedBy string `json:"released_by"`
	Active     bool   `json:"active"`
	Returns    *int64 `json:"returns" nullable:"true" doc:"Requests of the address after the block ended; null while it is active (and for blocks older than the newest 50 ended ones)"`
	// Origin is set only on fleet copies.
	Origin *threatBlockOriginBody `json:"origin,omitempty" doc:"Fleet copies only: the instance that made the fleet block. Absent on own blocks and on copies made before npme carried it"`
}

// threatBlockOriginBody is the instance that made a fleet block, as the fleet controller knows it.
type threatBlockOriginBody struct {
	InstanceID   string `json:"instance_id" doc:"The fleet controller's ID of the instance; local = the fleet controller itself; empty when only the name is known (a fleet block stored before npme kept the ID)"`
	InstanceName string `json:"instance_name" doc:"Its name in the fleet"`
	BlockedAt    int64  `json:"blocked_at" doc:"Unix ms when the fleet controller stored the fleet block (about when the instance blocked the address); 0 = not known"`
}

type threatProfileOutput struct {
	Body struct {
		IP        string                    `json:"ip"`
		Range     string                    `json:"range"`
		Note      string                    `json:"note,omitempty" enum:"profile_unavailable" doc:"profile_unavailable: the range holds only truncated rows of this address (privacy level); everything else is empty"`
		From      int64                     `json:"from" doc:"Start of the timeline (unix ms): the range start, or the start of the raw retention when that is later"`
		To        int64                     `json:"to"`
		Step      string                    `json:"step" enum:"hour,day"`
		Requests  int64                     `json:"requests"`
		FirstSeen int64                     `json:"first_seen" doc:"First request in the range (unix ms); 0 = none"`
		LastSeen  int64                     `json:"last_seen" doc:"Last request in the range (unix ms); 0 = none"`
		Country   string                    `json:"country"`
		ASN       int64                     `json:"asn"`
		ASNOrg    string                    `json:"asn_org"`
		Timeline  []threatProfilePointBody  `json:"timeline" doc:"Every bucket of the timeline"`
		Blocks    []threatProfileBlockBody  `json:"blocks" doc:"Every scanner block of the address and every range block containing it, ended ones too, newest first"`
		CrowdSec  []crowdsecHistoryItemBody `json:"crowdsec" doc:"The CrowdSec history rows of this value, oldest first"`
		Returns   int64                     `json:"returns" doc:"Requests after its latest block ended"`
	}
}

// threatsService builds the Threats queries over the analytics store, the CrowdSec history and the scanner; nil
// without analytics storage.
func threatsService(d Deps) *threats.Service {
	if d.Analytics == nil {
		return nil
	}
	q := d.Analytics.Query()
	if q == nil {
		return nil
	}
	o := threats.Options{Analytics: q, CS: d.Analytics.CSHistory(), Now: d.Now}
	if d.Scanner != nil {
		o.Blocks, o.Scanner = d.Scanner, d.Scanner
	}
	return threats.New(o)
}

// threatsAccess checks logs:read and analytics:read on all resources and returns the service.
func threatsAccess(ctx context.Context, d Deps) (*threats.Service, error) {
	if err := requireGlobal(ctx, authz.ScopeLogsRead); err != nil {
		return nil, err
	}
	if err := requireGlobal(ctx, authz.ScopeAnalyticsRead); err != nil {
		return nil, err
	}
	svc := threatsService(d)
	if svc == nil {
		return nil, analyticsUnavailable()
	}
	return svc, nil
}

func topItems(l []analytics.TopItem) []threatsTopItemBody {
	if l == nil {
		return nil
	}
	out := make([]threatsTopItemBody, len(l))
	for i, x := range l {
		out[i] = threatsTopItemBody{Key: x.Key, Label: x.Label, Requests: x.Requests}
	}
	return out
}

func ruleBodies(l []threats.RuleCount) []threatsRuleBody {
	out := make([]threatsRuleBody, len(l))
	for i, r := range l {
		out[i] = threatsRuleBody{Rule: r.Rule, Addresses: r.Addresses}
	}
	return out
}

func registerThreats(h huma.API, d Deps) {
	const tag = "threats"
	const access = "Needs logs:read and analytics:read on all resources; 503 analytics_unavailable without analytics storage."
	Register(h, huma.Operation{
		OperationID: "get-threats", Method: http.MethodGet, Path: "/api/v1/threats",
		Summary: "Get the threat numbers", Tags: []string{tag},
		Description: "The requests npme refused on purpose by block class over time (from the hour or day rollups, so 30d works beyond the raw retention), " +
			"KPIs, the scanner detection (distinct addresses per rule), the block conversion funnel (detected → watched → blocked by npme → pushed to CrowdSec → " +
			"banned by CrowdSec → came back; address level, raw retention only) and the top hosts, countries, autonomous systems, paths, user agents and rules. " +
			"Takes the analytics filters (from and to are replaced by range). Every class and rule can be opened in the request list with filter=blocked:is:<class> " +
			"or filter=rule:is:<rule>. With salt the answer adds address_hashes (see salt) for a fleet view that counts each address once. " + access,
	}, OpMeta{Scope: authz.ScopeLogsRead}, func(ctx context.Context, in *threatsInput) (*threatsOutput, error) {
		svc, err := threatsAccess(ctx, d)
		if err != nil {
			return nil, err
		}
		in.From, in.To = "", ""
		f, err := analyticsFilter(ctx, d, in.AnalyticsFilterParams)
		if err != nil {
			return nil, err
		}
		salt, err := addrSalt(in.Salt)
		if err != nil {
			return nil, err
		}
		sum, err := svc.SummaryHashed(ctx, f, in.Range, salt)
		if err != nil {
			return nil, analyticsQueryError(ctx, d, f, err)
		}
		out := &threatsOutput{}
		b := &out.Body
		c := sum.Counts
		b.Range, b.From, b.To, b.Step, b.Source, b.Raw, b.Hidden, b.Requests = sum.Range, c.From, c.To, c.Step, c.Source, sum.Raw, f.Hidden(), c.Requests
		k := sum.KPIs
		b.KPIs = threatsKPIsBody{Rejected: k.Rejected, RejectedShare: k.RejectedShare, RejectedAddresses: k.RejectedAddresses,
			DetectedAddresses: k.DetectedAddresses, WatchedNow: k.WatchedNow, DetectionRate: k.DetectionRate}
		b.Buckets = make([]threatsBucketBody, len(c.Points))
		for i, p := range c.Points {
			x := threatsBucketBody{T: p.T, Requests: p.Requests}
			for _, n := range p.Blocked {
				x.Rejected += n
			}
			for _, n := range p.Rules {
				x.RuleHits += n
			}
			b.Buckets[i] = x
		}
		b.Rejections = []threatsSeriesBody{}
		for _, class := range analytics.BlockedValues[1:] {
			total := c.Blocked[class]
			if total == 0 {
				continue
			}
			pts := make([]threatsPointBody, len(c.Points))
			for i, p := range c.Points {
				pts[i] = threatsPointBody{T: p.T, Count: p.Blocked[class]}
			}
			b.Rejections = append(b.Rejections, threatsSeriesBody{Class: class, Total: total, Points: pts})
		}
		if sum.Detection != nil {
			b.Detection = ruleBodies(sum.Rules)
		}
		if fn := sum.Funnel; fn != nil {
			b.Funnel = &threatsFunnelBody{Detected: fn.Detected, Watched: fn.Watched, Blocked: fn.Blocked, Pushed: fn.Pushed, Banned: fn.Banned,
				CameBack: fn.CameBack, KnownToCrowdSecBefore: fn.KnownBefore, MedianFirstHitToBlockSeconds: fn.MedianFirstHitToBlockSeconds,
				RepeatOffenders: fn.RepeatOffenders}
			b.FunnelSampled = fn.Sampled
		}
		b.FunnelNote = sum.FunnelNote
		b.Top.Hosts = make([]threatsHostBody, len(c.Hosts))
		for i, x := range c.Hosts {
			b.Top.Hosts[i] = threatsHostBody{HostID: x.Key, Requests: x.Requests, Rejected: x.Rejected, RuleHits: x.RuleHits}
		}
		b.Top.Countries = make([]threatsCountryBody, len(c.Countries))
		for i, x := range c.Countries {
			b.Top.Countries[i] = threatsCountryBody{Country: x.Key, Requests: x.Requests, Rejected: x.Rejected, RuleHits: x.RuleHits}
		}
		b.Top.ASNs, b.Top.Paths, b.Top.UserAgents = topItems(sum.ASNs), topItems(sum.Paths), topItems(sum.UserAgents)
		b.Top.Rules = ruleBodies(sum.Rules)
		if hs := sum.Hashes; hs != nil {
			b.AddressHashes = &threatsHashesBody{Addresses: hs.Addresses, Items: make([]threatsHashBody, len(hs.Items)), More: hs.More}
			for i, x := range hs.Items {
				b.AddressHashes.Items[i] = threatsHashBody{Hash: x.Hash, Requests: x.Requests, RefusedRequests: x.RefusedRequests, RuleHits: x.RuleHits,
					LastSeen: x.LastSeen, Rules: x.Rules, Watched: x.Watched, Blocks: x.Blocks, Pushed: x.Pushed, Banned: x.Banned, CameBack: x.CameBack,
					KnownToCrowdSecBefore: x.KnownBefore}
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-threat-addresses", Method: http.MethodGet, Path: "/api/v1/threats/addresses",
		Summary: "List the addresses that were refused or hit a rule", Tags: []string{tag},
		Description: "Full addresses (raw rows; truncated addresses are left out) with a refused request or a rule hit in the range, with their requests, " +
			"refused requests, rule hits, first and last request, country and autonomous system. A range that starts before the raw retention reads from its start. " +
			"Under All on a controller (get-fleet-live) the answers show the addresses seen on several instances. Takes the analytics filters (from and to are " +
			"replaced by range). " + access,
	}, OpMeta{Scope: authz.ScopeLogsRead}, func(ctx context.Context, in *threatAddressesInput) (*threatAddressesOutput, error) {
		svc, err := threatsAccess(ctx, d)
		if err != nil {
			return nil, err
		}
		in.From, in.To = "", ""
		f, err := analyticsFilter(ctx, d, in.AnalyticsFilterParams)
		if err != nil {
			return nil, err
		}
		ans, err := svc.Addresses(ctx, f, in.Range, in.Limit)
		if err != nil {
			return nil, analyticsQueryError(ctx, d, f, err)
		}
		out := &threatAddressesOutput{}
		out.Body.Range, out.Body.From, out.Body.To = in.Range, ans.From, ans.To
		out.Body.Items = make([]threatAddressBody, len(ans.Items))
		for i, a := range ans.Items {
			out.Body.Items[i] = threatAddressBody(a)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-threat-address", Method: http.MethodGet, Path: "/api/v1/threats/addresses/{ip}",
		Summary: "Get the profile of an address", Tags: []string{tag},
		Description: "The timeline of one address (requests, refused requests by class and rule hits per bucket, from raw rows), every scanner block of " +
			"the address and every range block containing it (ended ones too, with the requests after each ended), the CrowdSec history rows of the " +
			"address and its first and last request. An address the analytics store only truncated (privacy level) answers note profile_unavailable and " +
			"nothing else. 422 invalid_input for a bad address. " + access,
	}, OpMeta{Scope: authz.ScopeLogsRead}, func(ctx context.Context, in *threatAddressInput) (*threatProfileOutput, error) {
		svc, err := threatsAccess(ctx, d)
		if err != nil {
			return nil, err
		}
		a, err := netip.ParseAddr(in.IP)
		if err != nil || a.Zone() != "" {
			return nil, invalidAnalyticsInput("ip", "must be an IP address")
		}
		p, err := svc.Profile(ctx, a, in.Range)
		if err != nil {
			return nil, analyticsQueryError(ctx, d, analytics.Filter{}, err)
		}
		out := &threatProfileOutput{}
		b := &out.Body
		tl := p.Timeline
		b.IP, b.Range, b.Note, b.From, b.To, b.Step = p.IP, p.Range, p.Note, tl.From, tl.To, tl.Step
		b.Requests, b.FirstSeen, b.LastSeen, b.Country, b.ASN, b.ASNOrg = tl.Requests, tl.FirstSeen, tl.LastSeen, tl.Country, tl.ASN, tl.ASNOrg
		b.Timeline = make([]threatProfilePointBody, len(tl.Points))
		for i, x := range tl.Points {
			b.Timeline[i] = threatProfilePointBody{T: x.T, Requests: x.Requests, Rejected: x.Blocked, Rules: x.Rules}
		}
		now := d.Now()
		b.Blocks = make([]threatProfileBlockBody, len(p.Blocks))
		for i, x := range p.Blocks {
			b.Blocks[i] = threatProfileBlockBody{ID: x.ID, Kind: x.Kind, Target: x.Target(), Reason: x.Reason, CreatedAt: x.CreatedAt.UnixMilli(),
				ExpiresAt: unixMS(x.ExpiresAt), ReleasedAt: unixMS(x.ReleasedAt), ReleasedBy: x.ReleasedBy, Active: x.Active(now), Returns: x.Returns}
			if x.Kind == "fleet" && x.Origin != nil {
				b.Blocks[i].Origin = &threatBlockOriginBody{InstanceID: x.Origin.InstanceID, InstanceName: x.Origin.InstanceName, BlockedAt: unixMS(x.Origin.BlockedAt)}
			}
		}
		b.CrowdSec = make([]crowdsecHistoryItemBody, len(p.CrowdSec))
		for i, x := range p.CrowdSec {
			b.CrowdSec[i] = crowdsecHistoryItemBody{ID: x.ID, DecisionID: x.DecisionID, LAPIKey: x.LAPIKey, Origin: x.Origin,
				OriginClass: x.OriginClass, Scenario: x.Scenario, Scope: x.Scope, Value: x.Value, Type: x.Type, Country: x.Country,
				ASN: x.ASN, ASNOrg: x.ASNOrg, FirstSeen: x.FirstSeen, LastSeen: x.LastSeen, Until: x.Until, EndedAt: x.EndedAt,
				EndReason: x.EndReason, Applied: x.Applied, SkipReason: x.SkipReason, Active: x.Active}
		}
		b.Returns = p.Returns
		return out, nil
	})
}

// addrSalt decodes the salt parameter of the address hashes: "" = none, else 16 to 64 bytes in hex (422 invalid_input).
func addrSalt(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	salt, err := hex.DecodeString(s)
	if err != nil || len(salt) < threats.MinSalt || len(salt) > threats.MaxSalt {
		return nil, invalidAnalyticsInput("salt", "must be 16 to 64 bytes in hex (32 to 128 hex characters)")
	}
	return salt, nil
}

// unixMS is t in unix ms, 0 for the zero time.
func unixMS(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}
