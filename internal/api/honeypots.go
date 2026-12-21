package api

import (
	"context"
	"encoding/hex"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/threats"
)

// Honeypot statistics (owner UX round 2026-12-21, item 27): get-honeypot-stats. Like the Threats page it needs
// logs:read and analytics:read on all resources and answers 503 analytics_unavailable without analytics storage.

type honeypotCountryBody struct {
	Country   string `json:"country" doc:"ISO 3166-1 alpha-2 code; empty when unknown"`
	Addresses int64  `json:"addresses" doc:"Distinct caught addresses"`
}

type honeypotNumbersBody struct {
	Hits          int64                 `json:"hits" doc:"Requests to the honeypot (not ACME challenges, not 421 answers), also of truncated addresses"`
	Addresses     int64                 `json:"addresses" doc:"Distinct stored addresses among the hits (caught): the full address, or the /24 or /48 where the privacy level truncated it; rows without an address are not counted"`
	Blocked       int64                 `json:"blocked" doc:"Addresses a block of this honeypot (reason honeypot:<domain>) covers that was made in the range"`
	HitRealBefore int64                 `json:"hit_real_before" doc:"Blocked addresses that sent a request to a real host of this instance (not a honeypot, not the default server) in the range before their block"`
	SavedRequests int64                 `json:"saved_requests" doc:"Refused requests of the blocked addresses to the real hosts of this instance at or after their block"`
	Countries     []honeypotCountryBody `json:"countries" doc:"The countries with the most caught addresses (at most 5)"`
}

type honeypotStatBody struct {
	HostID         string              `json:"host_id"`
	Domains        []string            `json:"domains"`
	Enabled        bool                `json:"enabled"`
	CreatedAt      int64               `json:"created_at" doc:"Unix ms"`
	FirstHitAt     int64               `json:"first_hit_at" doc:"First hit at or after the creation of the host (unix ms); 0 = none known"`
	FirstHitHourly bool                `json:"first_hit_hourly" doc:"true when first_hit_at comes from the hour rollups (the host is older than the raw retention): precision one hour, ACME challenges included"`
	Numbers        honeypotNumbersBody `json:"numbers" doc:"The numbers of this honeypot"`
}

type honeypotHashBody struct {
	Hash          string `json:"hash" doc:"The first 8 bytes of HMAC-SHA256 under salt of the stored address text (the full address, or the /24 or /48 the privacy level keeps), hex"`
	Country       string `json:"country" doc:"Country of a caught address; empty when unknown or not caught here"`
	Caught        bool   `json:"caught" doc:"It hit a honeypot of this instance in the range"`
	Blocked       bool   `json:"blocked" doc:"A honeypot block of this instance made in the range covers it"`
	Fleet         bool   `json:"fleet" doc:"Only a copy of another instance's honeypot block (fleet:honeypot:<domain>) covers it"`
	HitRealBefore bool   `json:"hit_real_before" doc:"It sent a request to a real host of this instance before that block"`
}

type honeypotStatsOutput struct {
	Body struct {
		Range              string              `json:"range"`
		From               int64               `json:"from" doc:"Start of the rows read (unix ms): the range start, or the start of the raw retention when that is later (partial)"`
		To                 int64               `json:"to" doc:"End of the range (unix ms)"`
		Partial            bool                `json:"partial" doc:"true when the range starts before the raw retention: the numbers start at from"`
		Hosts              []honeypotStatBody  `json:"hosts" doc:"Every honeypot host of this instance (enabled or not), most hits first"`
		Total              honeypotNumbersBody `json:"total" doc:"All honeypot hosts of this instance, every address counted once (blocked, hit_real_before and saved_requests include blocks of honeypot hosts that no longer exist)"`
		FleetBlocked       int64               `json:"fleet_blocked" doc:"Addresses without an own honeypot block that a copy of another instance's honeypot block made in the range covers"`
		FleetHitRealBefore int64               `json:"fleet_hit_real_before" doc:"Of fleet_blocked: addresses with a request to a real host of this instance before the copy"`
		FleetSavedRequests int64               `json:"fleet_saved_requests" doc:"Refused requests of the fleet_blocked addresses to the real hosts of this instance at or after the copy"`
		AddressHashes      []honeypotHashBody  `json:"address_hashes" doc:"Only with salt: the caught and blocked addresses as keyed hashes (caught ones with the most hits first, at most 10 000), so a fleet view that sends one salt to every instance counts an address seen on several instances once; empty without salt"`
		AddressHashesMore  bool                `json:"address_hashes_more" doc:"More than 10 000 addresses: the rest is left out of address_hashes"`
		Sampled            bool                `json:"sampled" doc:"More than 100 000 (honeypot, address) pairs in the range: addresses, countries and address_hashes count the first 100 000"`
		BlocksSampled      bool                `json:"blocks_sampled" doc:"More than 10 000 blocks were made in the range: the newest 10 000 were used"`
	}
}

func honeypotNumbers(n threats.HoneypotNumbers) honeypotNumbersBody {
	out := honeypotNumbersBody{Hits: n.Hits, Addresses: n.Addresses, Blocked: n.Blocked, HitRealBefore: n.HitRealBefore,
		SavedRequests: n.SavedRequests, Countries: make([]honeypotCountryBody, len(n.Countries))}
	for i, c := range n.Countries {
		out.Countries[i] = honeypotCountryBody(c)
	}
	return out
}

type honeypotStatsInput struct {
	ThreatsRangeParam
	Salt string `query:"salt" maxLength:"128" doc:"Hex key (16 to 64 bytes) for address_hashes: each address is hashed with HMAC-SHA256 under it. Send the same random salt to every instance to count an address seen on several instances once. Without salt the answer has no address_hashes; a shorter or invalid salt is 422 invalid_input"`
}

func registerHoneypots(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "get-honeypot-stats", Method: http.MethodGet, Path: "/api/v1/honeypots/stats",
		Summary: "Get the honeypot statistics", Tags: []string{"threats"},
		Description: "How well the honeypot hosts of this instance work in the range: per honeypot and in total the hits, the distinct addresses caught, " +
			"the addresses blocked because of a honeypot, how many of them had sent requests to real hosts before the block, the refused requests " +
			"to real hosts after the block (requests saved), the first hit after the host was created and the top 5 countries; plus the same block " +
			"numbers for copies of other instances' honeypot blocks and, with salt, the addresses as keyed hashes for a fleet view that counts each address once. " +
			"Raw request rows only: a range that starts before the raw retention reads from its start (partial). Needs logs:read and analytics:read " +
			"on all resources; 503 analytics_unavailable without analytics storage.",
	}, OpMeta{Scope: authz.ScopeLogsRead}, func(ctx context.Context, in *honeypotStatsInput) (*honeypotStatsOutput, error) {
		svc, err := threatsAccess(ctx, d)
		if err != nil {
			return nil, err
		}
		var salt []byte
		if in.Salt != "" {
			if salt, err = hex.DecodeString(in.Salt); err != nil || len(salt) < threats.MinHoneypotSalt || len(salt) > 64 {
				return nil, invalidAnalyticsInput("salt", "must be 16 to 64 bytes in hex (32 to 128 hex characters)")
			}
		}
		all, err := d.Proxy.ListHosts(ctx)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		var hps []threats.HoneypotHost
		for _, x := range all {
			if x.Kind == hosts.KindHoneypot {
				hps = append(hps, threats.HoneypotHost{ID: x.ID, Domains: x.Domains, Enabled: x.Enabled, CreatedAt: x.CreatedAt})
			}
		}
		st, err := svc.Honeypots(ctx, hps, in.Range, salt)
		if err != nil {
			return nil, analyticsQueryError(ctx, d, analytics.Filter{}, err)
		}
		out := &honeypotStatsOutput{}
		b := &out.Body
		b.Range, b.From, b.To, b.Partial = st.Range, st.From.UnixMilli(), st.To.UnixMilli(), st.Partial
		b.Hosts = make([]honeypotStatBody, len(st.Hosts))
		for i, x := range st.Hosts {
			b.Hosts[i] = honeypotStatBody{HostID: x.ID, Domains: orEmpty(x.Domains), Enabled: x.Enabled, CreatedAt: x.CreatedAt.UnixMilli(),
				FirstHitAt: unixMS(x.FirstHit), FirstHitHourly: x.FirstHitHourly, Numbers: honeypotNumbers(x.HoneypotNumbers)}
		}
		b.Total = honeypotNumbers(st.Total)
		b.FleetBlocked, b.FleetHitRealBefore, b.FleetSavedRequests = st.FleetBlocked, st.FleetHitRealBefore, st.FleetSavedRequests
		b.AddressHashes = make([]honeypotHashBody, len(st.Hashes))
		for i, x := range st.Hashes {
			b.AddressHashes[i] = honeypotHashBody(x)
		}
		b.AddressHashesMore, b.Sampled, b.BlocksSampled = st.HashesMore, st.Sampled, st.BlocksSampled
		return out, nil
	})
}
