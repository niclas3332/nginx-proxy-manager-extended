package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/crowdsec"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

type scannerBlockBody struct {
	ID         string    `json:"id" doc:"Empty in a dry run of a new block"`
	IP         string    `json:"ip" example:"203.0.113.9" doc:"The blocked address, or the blocked range in CIDR notation"`
	Reason     string    `json:"reason" doc:"manual, rule:<rule id> (an automatic block of the scanner blocker: attack_paths, many_404s, host_sweep, default_server, no_user_agent, user_agents or rate_limit), honeypot:<domain> (a request to a honeypot host; the first domain of the host), auto (automatic blocks made before the blocking rules) or fleet:<rule> (a copy of a fleet block: fleet:manual for a block an admin made for all instances, fleet:<rule id> or fleet:honeypot:<domain> for an automatic block an instance reported)"`
	Note       string    `json:"note"`
	Patterns   []string  `json:"patterns" doc:"Patterns and rule hits (rule:<id>, ua:<user-agent pattern>) of the address, the most hits first (automatic blocks)"`
	HostIDs    []string  `json:"host_ids" doc:"Hosts the address hit (automatic blocks)"`
	Hits       int       `json:"hits" doc:"Pattern hits or 404 responses in the window that led to the block"`
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  string    `json:"created_by" doc:"auto, or the user or token that blocked the address"`
	ExpiresAt  time.Time `json:"expires_at,omitzero" doc:"Absent: blocked until unblocked"`
	ReleasedAt time.Time `json:"released_at,omitzero" doc:"Absent while the block is not released"`
	ReleasedBy string    `json:"released_by" doc:"expired, allow_list (the address became never-blocked: allow list, private networks or a trusted proxy), or the user or token that unblocked the address; empty while not released"`
	Active     bool      `json:"active" doc:"Not released and not expired"`
	Fleet      bool      `json:"fleet" doc:"A copy of a fleet block (reason fleet:<rule>): it applies on every instance of the fleet and ends on the fleet controller"`
	// Origin is set only on fleet blocks.
	Origin *scannerBlockOriginBody `json:"origin,omitempty" doc:"Fleet blocks only: the instance that made the fleet block. Absent on own blocks and on copies made before npme carried it"`
}

// scannerBlockOriginBody is the instance that made a fleet block, as the fleet controller knows it.
type scannerBlockOriginBody struct {
	InstanceID   string    `json:"instance_id" doc:"The fleet controller's ID of the instance; local = the fleet controller itself; empty when only the name is known (a fleet block stored before npme kept the ID)"`
	InstanceName string    `json:"instance_name" doc:"Its name in the fleet"`
	BlockedAt    time.Time `json:"blocked_at,omitzero" doc:"When the fleet controller stored the fleet block (about when the instance blocked the address)"`
}

func blockOriginBody(o *scanner.BlockOrigin) *scannerBlockOriginBody {
	if o == nil {
		return nil
	}
	return &scannerBlockOriginBody{InstanceID: o.InstanceID, InstanceName: o.InstanceName, BlockedAt: o.BlockedAt}
}

type scannerSuspectBody struct {
	IP       string    `json:"ip" example:"203.0.113.9"`
	Hits     int       `json:"hits" doc:"Pattern hits in the window"`
	NotFound int       `json:"not_found" doc:"404 responses in the window (counted only while not_found_threshold is on)"`
	Patterns []string  `json:"patterns" doc:"Patterns hit, the most hits first (at most 5)"`
	HostIDs  []string  `json:"host_ids"`
	LastHit  time.Time `json:"last_hit"`
}

type getScannerStatusOutput struct {
	Body struct {
		Enabled      bool                 `json:"enabled" doc:"Whether the blocker blocks automatically (false while the stored settings are invalid)"`
		ActiveBlocks int                  `json:"active_blocks"`
		Blocks24h    int                  `json:"blocks_24h" doc:"Blocks created in the last 24 hours"`
		TrackedIPs   int                  `json:"tracked_ips" doc:"Addresses scored in memory"`
		Suspects     []scannerSuspectBody `json:"suspects" doc:"Up to 20 scored addresses below the threshold, the most hits first"`
	}
}

type listScannerBlocksInput struct {
	State  string `query:"state" default:"active" doc:"active (default), released or all"`
	IP     string `query:"ip" maxLength:"64" example:"203.0.113.9" doc:"Only blocks of exactly this address or CIDR range (check-ip-block lists the blocks that cover an address)"`
	Limit  int    `query:"limit" default:"100" minimum:"1" maximum:"500" doc:"Maximum number of blocks"`
	Cursor string `query:"cursor" maxLength:"100" doc:"next_cursor of the previous page"`
}

type listScannerBlocksOutput struct {
	Body struct {
		Blocks     []scannerBlockBody `json:"blocks" doc:"Newest first"`
		NextCursor string             `json:"next_cursor" doc:"Pass as cursor to get the next page; empty when this page has fewer blocks than limit"`
	}
}

type blockIPInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the block without storing it"`
	Body   struct {
		IP              string `json:"ip" maxLength:"64" example:"203.0.113.9" doc:"IPv4 or IPv6 address, or a CIDR range of at most an IPv4 /16 or an IPv6 /48 (no host bits). A range block reloads nginx within 10 seconds."`
		DurationMinutes int    `json:"duration_minutes,omitempty" minimum:"0" maximum:"525600" doc:"0 (default): until unblocked"`
		Note            string `json:"note,omitempty" maxLength:"200" doc:"Why the address is blocked"`
		Fleet           bool   `json:"fleet,omitempty" doc:"Block the address on every instance of the fleet (fleet controller only, else 409 fleet_wrong_role); the block is a fleet block with reason fleet:manual"`
	}
}

type blockIPOutput struct {
	Body struct {
		Block    scannerBlockBody `json:"block"`
		Replaced bool             `json:"replaced" doc:"true when the address was already blocked: that block got the new duration and note"`
		DryRun   bool             `json:"dry_run" doc:"true when the block was only validated and not stored"`
	}
}

type unblockIPInput struct {
	clientInfo
	ID     string `path:"id" maxLength:"64"`
	DryRun bool   `query:"dry_run" doc:"Check the block without releasing it"`
}

type unblockIPOutput struct {
	Body struct {
		Block    scannerBlockBody     `json:"block"`
		CrowdSec *unblockCrowdSecBody `json:"crowdsec,omitempty" doc:"Present while CrowdSec is on (not on a dry run): the CrowdSec decisions of exactly this address or range that npme removed"`
		DryRun   bool                 `json:"dry_run" doc:"true when the block was only checked and not released"`
	}
}

type unblockCrowdSecBody struct {
	Deleted int    `json:"deleted" doc:"Decisions the CrowdSec Local API deleted"`
	Error   string `json:"error" doc:"Why CrowdSec may still block the address (no machine login, or the Local API failed); empty on success"`
}

// ScannerSettingsBody are the scanner blocker settings.
type ScannerSettingsBody struct {
	Enabled           bool     `json:"enabled" doc:"Block scanners automatically"`
	Threshold         int      `json:"threshold" example:"5" doc:"Pattern hits in the window that block an address (1..1000)"`
	WindowMinutes     int      `json:"window_minutes" example:"10" doc:"Scoring window in minutes (1..60)"`
	BlockMinutes      int      `json:"block_minutes" example:"1440" doc:"Duration of an automatic block in minutes (1..43200)"`
	Escalate          bool     `json:"escalate" doc:"Double the duration for every automatic block of the same address in the last 30 days, at most 30 days"`
	NotFoundThreshold int      `json:"not_found_threshold" example:"0" doc:"404 responses of any path in the window that also block an address: 0 (off) or 20..10000"`
	NeverBlockPrivate bool     `json:"never_block_private" doc:"Never block private, link-local and CGNAT (100.64.0.0/10) addresses"`
	AllowCIDRs        []string `json:"allow_cidrs" example:"[\"198.51.100.0/24\"]" doc:"Addresses and CIDRs that are never blocked (at most 100). Loopback and the addresses of enabled proxy profiles are never blocked anyway."`
	AllowHosts        []string `json:"allow_hosts" required:"false" maxItems:"20" example:"[\"home.example.org\"]" doc:"Host names whose addresses are never blocked (at most 20; resolved every 5 minutes, the last good answer is kept). Absent on a change: the stored list stays."`
	BuiltinPatterns   bool     `json:"builtin_patterns" doc:"Use the built-in patterns (builtin)"`
	CustomPatterns    []string `json:"custom_patterns" example:"[\"/backup.zip\"]" doc:"Own patterns (at most 100): lowercase, start with / or *, * only as the first and/or last character, 2..200 characters. /a exact, /a* prefix, *a suffix, *a* contains."`
	IPv6PrefixBlock   string   `json:"ipv6_prefix_block,omitempty" enum:"off,64" doc:"off (default) or 64: an automatic block of an IPv6 address blocks its whole /64 (unless the /64 holds a never-blocked address). Absent: off."`
	// The rule objects are pointers so an older client can leave them out: absent keeps the stored rule.
	HostSweep     *ScannerHostSweepBody   `json:"host_sweep,omitempty" doc:"Rule host_sweep: an address that requests many different hosts in a short time is blocked. Absent on a change: the stored rule stays."`
	DefaultServer *ScannerToggleBody      `json:"default_server,omitempty" doc:"Rule default_server: a request to the default server (a Host no host serves; not ACME challenges, not the HTTPS answer 421) is one hit. Absent on a change: the stored rule stays."`
	NoUserAgent   *ScannerToggleBody      `json:"no_user_agent,omitempty" doc:"Rule no_user_agent: a request without User-Agent header is one hit (default off). Absent on a change: the stored rule stays."`
	UserAgents    *ScannerUARuleBody      `json:"user_agents,omitempty" doc:"Rule user_agents: nginx refuses requests of known scanner user agents (444); each refused request is one hit, a pattern with ban blocks at once. Absent on a change: the stored rule stays."`
	Honeypot      *ScannerToggleBody      `json:"honeypot,omitempty" doc:"Rule honeypot (default on): any request to a honeypot host (kind honeypot) blocks the address at once (reason honeypot:<domain>; the block duration of the scanner with its escalation, or no end when the host bans forever). Off: the honeypot still answers but blocks nothing. Absent on a change: the stored rule stays."`
	RequestRate   *ScannerRequestRateBody `json:"request_rate,omitempty" doc:"Rule request_rate: nginx's DoS limits, the global defaults of every proxy, site and app host that inherits them (a host can turn each one off or set its own value). A change re-renders the nginx config (nginx -t and a reload). Absent on a change: the stored rule stays."`
	RateLimit     *ScannerRateBanBody     `json:"rate_limit,omitempty" doc:"Rule rate_limit: an address that gets threshold answers 429 of a request rate within one minute is blocked (reason rule:rate_limit). Answers 503 of a connection limit never count. Absent on a change: the stored rule stays."`
}

// ScannerRequestRateBody is the request rate rule (nginx limits).
type ScannerRequestRateBody struct {
	Enabled             bool                 `json:"enabled" doc:"Use the global defaults below (default on). Off: only own host values apply and the total is off."`
	Rate                int                  `json:"rate" example:"50" doc:"Requests per second per address and host (1..10000); above rate plus burst nginx answers 429 with Retry-After: 1"`
	Burst               int                  `json:"burst" example:"1000" doc:"Requests above the rate an address may send at once (0..100000)"`
	UpstreamConcurrency int                  `json:"upstream_concurrency" example:"0" doc:"Concurrent requests to the upstream of each proxy and app host: 0 (off, default) or 1..10000; above it nginx answers 503"`
	ConnPerAddress      int                  `json:"conn_per_address" example:"0" doc:"Concurrent connections per address and host: 0 (off, default) or 1..10000; above it nginx answers 503"`
	Total               ScannerTotalRateBody `json:"total" doc:"The instance-wide request rate per address across every limited host (no per-host setting)"`
}

// ScannerTotalRateBody is the instance-wide request rate per address.
type ScannerTotalRateBody struct {
	Enabled bool `json:"enabled" doc:"Default off"`
	Rate    int  `json:"rate" example:"200" doc:"Requests per second per address across all limited hosts (1..10000)"`
	Burst   int  `json:"burst" example:"2000" doc:"0..100000"`
}

// ScannerRateBanBody is the flood ban rule.
type ScannerRateBanBody struct {
	Enabled   bool `json:"enabled" doc:"Default on"`
	Threshold int  `json:"threshold" example:"500" doc:"Answers 429 of a request rate to one address within one minute that block it (50..100000)"`
}

// ScannerHostSweepBody is the host sweep rule.
type ScannerHostSweepBody struct {
	Enabled       bool `json:"enabled"`
	Hosts         int  `json:"hosts" example:"8" doc:"Different hosts one address requests inside the window that block it (3..64)"`
	WindowMinutes int  `json:"window_minutes" example:"10" doc:"Window in minutes (1..60)"`
}

// ScannerToggleBody is a rule that is only on or off.
type ScannerToggleBody struct {
	Enabled bool `json:"enabled"`
}

// ScannerUARuleBody is the blocked user agents rule.
type ScannerUARuleBody struct {
	Enabled    bool                 `json:"enabled"`
	BuiltinOff []string             `json:"builtin_off" required:"false" doc:"Built-in patterns (builtin_user_agents) that are not used"`
	BuiltinBan []string             `json:"builtin_ban" required:"false" doc:"Built-in patterns whose first refused request blocks the address at once"`
	Custom     []ScannerUAEntryBody `json:"custom" required:"false" maxItems:"100" doc:"Own patterns (at most 100)"`
}

// ScannerUAEntryBody is an own blocked user-agent pattern.
type ScannerUAEntryBody struct {
	Pattern string `json:"pattern" maxLength:"64" example:"badbot" doc:"Text the User-Agent header contains (case insensitive): 2..64 characters of a-z, 0-9, space and . _ / + ( ) -, starting with a letter or digit; saved lowercase"`
	Ban     bool   `json:"ban" required:"false" doc:"The first refused request blocks the address at once"`
}

// ScannerRulesBody are the blocking rules a fleet controller shares: the scanner settings without the allow fields.
type ScannerRulesBody struct {
	Enabled           bool                   `json:"enabled"`
	Threshold         int                    `json:"threshold"`
	WindowMinutes     int                    `json:"window_minutes"`
	BlockMinutes      int                    `json:"block_minutes"`
	Escalate          bool                   `json:"escalate"`
	NotFoundThreshold int                    `json:"not_found_threshold"`
	BuiltinPatterns   bool                   `json:"builtin_patterns"`
	CustomPatterns    []string               `json:"custom_patterns"`
	IPv6PrefixBlock   string                 `json:"ipv6_prefix_block"`
	HostSweep         ScannerHostSweepBody   `json:"host_sweep"`
	DefaultServer     ScannerToggleBody      `json:"default_server"`
	NoUserAgent       ScannerToggleBody      `json:"no_user_agent"`
	UserAgents        ScannerUARuleBody      `json:"user_agents"`
	Honeypot          ScannerToggleBody      `json:"honeypot"`
	RequestRate       ScannerRequestRateBody `json:"request_rate"`
	RateLimit         ScannerRateBanBody     `json:"rate_limit"`
}

// ScannerSettingsOutputBody are the scanner blocker settings with the read state and the built-in patterns.
type ScannerSettingsOutputBody struct {
	ScannerSettingsBody
	StoredInvalid     bool              `json:"stored_invalid" doc:"true when the stored settings could not be read: the blocker is off until valid settings are saved"`
	Builtin           []string          `json:"builtin" doc:"The built-in patterns"`
	BuiltinUserAgents []string          `json:"builtin_user_agents" doc:"The built-in blocked user-agent patterns"`
	FleetRules        *ScannerRulesBody `json:"fleet_rules" required:"false" doc:"The rules a fleet controller shares with this instance; they are used instead of the rule fields above (change them on the controller). null while this instance uses its own rules."`
	RuleOverrides     []string          `json:"rule_overrides" doc:"Rules turned off on this instance while it uses the shared rules (update-scanner-rule-overrides)"`
}

type scannerSettingsOutput struct{ Body ScannerSettingsOutputBody }

type updateScannerSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   ScannerSettingsBody
}

type updateScannerSettingsOutput struct {
	Body struct {
		ScannerSettingsOutputBody
		DryRun bool `json:"dry_run" doc:"true when the settings were only validated and not saved"`
	}
}

// scannerError maps an error of the scanner service to an API problem. Unknown errors are logged and become a 500.
func scannerError(ctx context.Context, d Deps, err error) error {
	var verr *hosts.ValidationError
	switch {
	case errors.Is(err, scanner.ErrTooManyRates) && errors.As(err, &verr):
		return Err(http.StatusUnprocessableEntity, "invalid_input", verr.Field+": "+verr.Reason,
			"Use a request rate that is already in use (the global rate or an own rate of a host), or give some hosts the same own rate first.")
	case errors.Is(err, scanner.ErrNotBlockable):
		return Err(http.StatusUnprocessableEntity, "ip_not_blockable",
			"This address is never blocked: loopback, trusted proxy, allow list or private network.",
			"Remove it from the allow list or turn off Never block private addresses in Settings → Scanner blocker; trusted proxy addresses can never be blocked.")
	case errors.As(err, &verr):
		return invalidAnalyticsInput(verr.Field, verr.Reason)
	case errors.Is(err, hosts.ErrNotFound):
		return Err(http.StatusNotFound, "not_found", "The block does not exist or is already released.",
			"List the active blocks with GET /api/v1/scanner/blocks to find the ID.")
	case errors.Is(err, scanner.ErrFleetManaged):
		return Err(http.StatusConflict, "fleet_managed", "This address is blocked by a fleet block of the fleet controller.",
			"End it on the fleet controller: Blocked IPs → Unblock (all instances).")
	case errors.Is(err, fleet.ErrWrongRole):
		return fleetBlocksWrongRole()
	case errors.Is(err, fleet.ErrFleetBlocksFull):
		return Err(http.StatusConflict, "fleet_blocks_full", "10000 fleet blocks are active.",
			"Unblock fleet blocks that are no longer needed, or block the address on this instance only.")
	}
	if ctx.Err() == nil {
		d.Log.Error("scanner service", "error", err)
	}
	return internalError()
}

// unblockCrowdSec removes the CrowdSec decisions of exactly the unblocked address or range (crowdsec.Unblocked); nil
// while CrowdSec is off. It runs after the scanner released the block, so a client that hangs up does not stop it.
func (d Deps) unblockCrowdSec(ctx context.Context, b scanner.Block) *unblockCrowdSecBody {
	target := b.Net
	if !target.IsValid() {
		target = netip.PrefixFrom(b.IP, b.IP.BitLen())
	}
	return d.unblockCrowdSecTarget(ctx, target)
}

// unblockCrowdSecTarget removes the CrowdSec decisions whose value is exactly target (an address as /32 or /128, or a
// range); nil while CrowdSec is off. A client that hangs up does not stop it.
func (d Deps) unblockCrowdSecTarget(ctx context.Context, target netip.Prefix) *unblockCrowdSecBody {
	if d.CrowdSec == nil {
		return nil
	}
	n, err := d.CrowdSec.Unblocked(context.WithoutCancel(ctx), target)
	switch {
	case errors.Is(err, crowdsec.ErrDisabled):
		return nil
	case errors.Is(err, crowdsec.ErrMachineRequired):
		return &unblockCrowdSecBody{Error: "CrowdSec still blocks this address: enter the machine login in Settings → CrowdSec."}
	case err != nil:
		return &unblockCrowdSecBody{Error: "CrowdSec may still block this address: removing its decisions failed (" + crowdsec.ErrorClass(err) + ")."}
	}
	return &unblockCrowdSecBody{Deleted: n}
}

func blockResponse(b scanner.Block, now time.Time) scannerBlockBody {
	out := scannerBlockBody{
		ID: b.ID, IP: b.Target(), Reason: b.Reason, Note: b.Note, Patterns: orEmpty(b.Patterns), HostIDs: orEmpty(b.HostIDs),
		Hits: b.Hits, CreatedAt: b.CreatedAt, CreatedBy: b.CreatedBy, ExpiresAt: b.ExpiresAt, ReleasedAt: b.ReleasedAt,
		ReleasedBy: b.ReleasedBy, Active: b.Active(now), Fleet: scanner.IsFleetReason(b.Reason),
	}
	if out.Fleet {
		out.Origin = blockOriginBody(b.Origin)
	}
	return out
}

// fleetBlockResponse is the block body of a fleet block (a fleet answer of block-ip or unblock-ip); controller is the
// controller's name (the origin of a block an admin made).
func fleetBlockResponse(b fleetstore.FleetBlock, active bool, controller string) scannerBlockBody {
	out := scannerBlockBody{ID: b.ID, IP: b.Target, Reason: scanner.ReasonFleetPrefix + b.Rule, Note: b.Note, Patterns: orEmpty(b.Patterns),
		HostIDs: []string{}, CreatedAt: time.UnixMilli(b.CreatedAt).UTC(), CreatedBy: b.CreatedBy, Active: active, Fleet: true,
		Origin: blockOriginBody(fleet.BlockOrigin(b.Source, b.SourceID, b.CreatedAt, controller))}
	if b.ExpiresAt > 0 {
		out.ExpiresAt = time.UnixMilli(b.ExpiresAt).UTC()
	}
	return out
}

// fleetBlocksWrongRole is the answer to block-ip with fleet=true where this instance is not a fleet controller.
func fleetBlocksWrongRole() error {
	return Err(http.StatusConflict, "fleet_wrong_role", "Fleet blocks are made on the fleet controller.",
		"Block the address on the fleet controller, or leave fleet off to block it on this instance only.")
}

// blockFleet is block-ip with fleet=true: a fleet block with rule manual on this controller (applied here at once and
// on the instances at the next sync). A dry run checks the role, the address and the never-block set.
func blockFleet(ctx context.Context, d Deps, p authz.Principal, in *blockIPInput) (*blockIPOutput, error) {
	if d.Fleet == nil {
		return nil, fleetBlocksWrongRole()
	}
	fin := fleet.FleetBlockInput{Target: in.Body.IP, Rule: "manual", Note: in.Body.Note}
	now := d.Now()
	if in.Body.DurationMinutes > 0 {
		fin.Until = now.Add(time.Duration(in.Body.DurationMinutes) * time.Minute)
	}
	out := &blockIPOutput{}
	if in.DryRun {
		target, err := d.Fleet.CheckFleetBlock(ctx, fin)
		if err != nil {
			return nil, scannerError(ctx, d, err)
		}
		b := fleetstore.FleetBlock{Target: target, Rule: fin.Rule, Note: fin.Note, CreatedBy: cmp.Or(p.Label, string(p.Kind)), CreatedAt: now.UnixMilli()}
		if !fin.Until.IsZero() {
			b.ExpiresAt = fin.Until.UnixMilli()
		}
		out.Body.Block, out.Body.DryRun = fleetBlockResponse(b, true, d.Fleet.Name(ctx)), true
		return out, nil
	}
	b, created, err := d.Fleet.CreateFleetBlock(fleet.WithAuditIP(ctx, in.ip), p, fin)
	if err != nil {
		return nil, scannerError(ctx, d, err)
	}
	out.Body.Block, out.Body.Replaced = fleetBlockResponse(b, true, d.Fleet.Name(ctx)), !created
	return out, nil
}

func scannerSettingsResponse(svc *scanner.Service, s scanner.Settings, invalid bool) ScannerSettingsOutputBody {
	out := ScannerSettingsOutputBody{ScannerSettingsBody: scannerSettingsBody(s), StoredInvalid: invalid,
		Builtin: append([]string{}, scanner.Builtin...), BuiltinUserAgents: append([]string{}, scanner.BuiltinUserAgents...),
		RuleOverrides: []string{}}
	if r := svc.FleetRules(); r != nil {
		b := scannerRulesBody(*r)
		out.FleetRules = &b
		out.RuleOverrides = orEmpty(svc.RuleOverrides())
	}
	return out
}

func requestRateBody(r scanner.RateRule) ScannerRequestRateBody {
	return ScannerRequestRateBody{Enabled: r.Enabled, Rate: r.Rate, Burst: r.Burst, UpstreamConcurrency: r.UpstreamConcurrency,
		ConnPerAddress: r.ConnPerAddress, Total: ScannerTotalRateBody{Enabled: r.Total.Enabled, Rate: r.Total.Rate, Burst: r.Total.Burst}}
}

func requestRateRule(b ScannerRequestRateBody) scanner.RateRule {
	return scanner.RateRule{Enabled: b.Enabled, Rate: b.Rate, Burst: b.Burst, UpstreamConcurrency: b.UpstreamConcurrency,
		ConnPerAddress: b.ConnPerAddress, Total: scanner.TotalRule{Enabled: b.Total.Enabled, Rate: b.Total.Rate, Burst: b.Total.Burst}}
}

func uaRuleBody(u scanner.UARule) ScannerUARuleBody {
	b := ScannerUARuleBody{Enabled: u.Enabled, BuiltinOff: orEmpty(u.BuiltinOff), BuiltinBan: orEmpty(u.BuiltinBan),
		Custom: make([]ScannerUAEntryBody, len(u.Custom))}
	for i, e := range u.Custom {
		b.Custom[i] = ScannerUAEntryBody(e)
	}
	return b
}

func (b ScannerUARuleBody) rule() scanner.UARule {
	u := scanner.UARule{Enabled: b.Enabled, BuiltinOff: orEmpty(b.BuiltinOff), BuiltinBan: orEmpty(b.BuiltinBan),
		Custom: make([]scanner.UAEntry, len(b.Custom))}
	for i, e := range b.Custom {
		u.Custom[i] = scanner.UAEntry(e)
	}
	return u
}

// scannerSettingsBody is the body of s with every rule object present.
func scannerSettingsBody(s scanner.Settings) ScannerSettingsBody {
	hs, ds, nu, ua := ScannerHostSweepBody(s.HostSweep), ScannerToggleBody(s.DefaultServer), ScannerToggleBody(s.NoUserAgent), uaRuleBody(s.UserAgents)
	rr, rl, hp := requestRateBody(s.RequestRate), ScannerRateBanBody(s.RateLimitBan), ScannerToggleBody(s.Honeypot)
	return ScannerSettingsBody{
		Enabled: s.Enabled, Threshold: s.Threshold, WindowMinutes: s.WindowMinutes, BlockMinutes: s.BlockMinutes, Escalate: s.Escalate,
		NotFoundThreshold: s.NotFoundThreshold, NeverBlockPrivate: s.NeverBlockPrivate, AllowCIDRs: orEmpty(s.AllowCIDRs),
		AllowHosts: orEmpty(s.AllowHosts), BuiltinPatterns: s.BuiltinPatterns, CustomPatterns: orEmpty(s.CustomPatterns), IPv6PrefixBlock: s.IPv6PrefixBlock,
		HostSweep: &hs, DefaultServer: &ds, NoUserAgent: &nu, UserAgents: &ua, Honeypot: &hp, RequestRate: &rr, RateLimit: &rl,
	}
}

// scannerSettingsOf returns the scanner settings of b; a rule object that b leaves out keeps its value in cur. (A
// function, not a method: ScannerSettingsBody is embedded and huma's schema links need embedded types without methods.)
func scannerSettingsOf(b ScannerSettingsBody, cur scanner.Settings) scanner.Settings {
	s := scanner.Settings{
		Enabled: b.Enabled, Threshold: b.Threshold, WindowMinutes: b.WindowMinutes, BlockMinutes: b.BlockMinutes, Escalate: b.Escalate,
		NotFoundThreshold: b.NotFoundThreshold, NeverBlockPrivate: b.NeverBlockPrivate, AllowCIDRs: b.AllowCIDRs,
		AllowHosts: b.AllowHosts, BuiltinPatterns: b.BuiltinPatterns, CustomPatterns: b.CustomPatterns, IPv6PrefixBlock: b.IPv6PrefixBlock,
		HostSweep: cur.HostSweep, DefaultServer: cur.DefaultServer, NoUserAgent: cur.NoUserAgent, UserAgents: cur.UserAgents,
		RequestRate: cur.RequestRate, RateLimitBan: cur.RateLimitBan, Honeypot: cur.Honeypot,
	}
	if b.AllowHosts == nil {
		s.AllowHosts = cur.AllowHosts
	}
	if b.HostSweep != nil {
		s.HostSweep = scanner.HostSweepRule(*b.HostSweep)
	}
	if b.DefaultServer != nil {
		s.DefaultServer = scanner.ToggleRule(*b.DefaultServer)
	}
	if b.NoUserAgent != nil {
		s.NoUserAgent = scanner.ToggleRule(*b.NoUserAgent)
	}
	if b.UserAgents != nil {
		s.UserAgents = b.UserAgents.rule()
	}
	if b.Honeypot != nil {
		s.Honeypot = scanner.ToggleRule(*b.Honeypot)
	}
	if b.RequestRate != nil {
		s.RequestRate = requestRateRule(*b.RequestRate)
	}
	if b.RateLimit != nil {
		s.RateLimitBan = scanner.RateBanRule(*b.RateLimit)
	}
	return s
}

func scannerRulesBody(r scanner.Rules) ScannerRulesBody {
	return ScannerRulesBody{
		Enabled: r.Enabled, Threshold: r.Threshold, WindowMinutes: r.WindowMinutes, BlockMinutes: r.BlockMinutes, Escalate: r.Escalate,
		NotFoundThreshold: r.NotFoundThreshold, BuiltinPatterns: r.BuiltinPatterns, CustomPatterns: orEmpty(r.CustomPatterns),
		IPv6PrefixBlock: r.IPv6PrefixBlock, HostSweep: ScannerHostSweepBody(r.HostSweep), DefaultServer: ScannerToggleBody(r.DefaultServer),
		NoUserAgent: ScannerToggleBody(r.NoUserAgent), UserAgents: uaRuleBody(r.UserAgents), Honeypot: ScannerToggleBody(r.Honeypot),
		RequestRate: requestRateBody(r.RequestRate), RateLimit: ScannerRateBanBody(r.RateLimitBan),
	}
}

// fleetRulesManaged is the answer to a rule change while this instance uses the rules shared by the fleet controller.
func fleetRulesManaged() error {
	return Err(http.StatusConflict, "fleet_managed", "The blocking rules are shared by the fleet controller.",
		"Change them on the controller, or turn single rules off on this instance.")
}

func registerScanner(h huma.API, d Deps) {
	const tag = "scanner"
	read, write := authz.ScopeLogsRead, authz.ScopeScannerWrite

	Register(h, huma.Operation{
		OperationID: "get-scanner-status", Method: http.MethodGet, Path: "/api/v1/scanner/status",
		Summary: "Get the scanner blocker status", Tags: []string{tag},
		Description: "Whether the blocker runs, active blocks, blocks of the last 24 hours and the scored addresses below the threshold. " +
			"Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*getScannerStatusOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		st, err := d.Scanner.Status(ctx)
		if err != nil {
			return nil, scannerError(ctx, d, err)
		}
		out := &getScannerStatusOutput{}
		b := &out.Body
		b.Enabled, b.ActiveBlocks, b.Blocks24h, b.TrackedIPs = st.Enabled, st.ActiveBlocks, st.Blocks24h, st.TrackedIPs
		b.Suspects = make([]scannerSuspectBody, len(st.Suspects))
		for i, s := range st.Suspects {
			b.Suspects[i] = scannerSuspectBody{IP: s.IP.String(), Hits: s.Hits, NotFound: s.NotFound, Patterns: orEmpty(s.Patterns),
				HostIDs: orEmpty(s.HostIDs), LastHit: s.LastHit.UTC()}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-scanner-blocks", Method: http.MethodGet, Path: "/api/v1/scanner/blocks",
		Summary: "List blocked IP addresses, newest first", Tags: []string{tag},
		Description: "Active blocks, or released blocks (kept 90 days). Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *listScannerBlocksInput) (*listScannerBlocksOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		f := scanner.BlockFilter{State: in.State, Limit: in.Limit}
		if in.IP != "" {
			if _, _, err := scanner.ParseTarget(in.IP); err != nil {
				return nil, invalidAnalyticsInput("ip", "must be an IP address or a CIDR range")
			}
			f.IP = in.IP
		}
		if in.Cursor != "" {
			c, err := audit.ParseCursor(in.Cursor)
			if err != nil {
				return nil, invalidAnalyticsInput("cursor", "must be next_cursor of the previous page")
			}
			f.Cursor = &c
		}
		list, err := d.Scanner.ListBlocks(ctx, f)
		if err != nil {
			return nil, scannerError(ctx, d, err)
		}
		now := d.Now()
		out := &listScannerBlocksOutput{}
		out.Body.Blocks = make([]scannerBlockBody, len(list))
		for i, b := range list {
			out.Body.Blocks[i] = blockResponse(b, now)
		}
		if len(list) > 0 && len(list) >= in.Limit {
			out.Body.NextCursor = list[len(list)-1].Cursor().String()
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "block-ip", Method: http.MethodPost, Path: "/api/v1/scanner/blocks", DefaultStatus: http.StatusCreated,
		Summary: "Block an IP address", Tags: []string{tag},
		Description: "nginx closes every connection of the address (status 444) on all hosts except the admin host, from the next request on; " +
			"nginx is not reloaded. A CIDR range (IPv4 /16 or longer, IPv6 /48 or longer) is blocked after an nginx reload within 10 seconds; " +
			"a range that contains a never-blocked address is refused (422 ip_not_blockable). Blocking an address that is already blocked gives that block the new duration and note (replaced). " +
			"Loopback, trusted proxy addresses, the allow list and (while never_block_private is on) private addresses are never blocked: 422 ip_not_blockable. " +
			"Recorded in the audit log as scanner.ip_blocked. Needs scanner:write on all resources. " +
			"fleet=true (fleet controller only, else 409 fleet_wrong_role) makes a fleet block instead: it applies here at once and on every " +
			"instance the fleet_blocks share includes at the next sync (each instance skips addresses it never blocks); an active fleet block of " +
			"the same address is returned with replaced true and stays unchanged; at most 10000 fleet blocks (409 fleet_blocks_full). " +
			"Recorded as scanner.fleet_block_created. On a managed instance an address a fleet block covers cannot be blocked here (409 fleet_managed).",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *blockIPInput) (*blockIPOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		if in.Body.Fleet {
			return blockFleet(ctx, d, p, in)
		}
		b, replaced, err := d.Scanner.Block(ctx, p, in.ip, scanner.BlockInput{IP: in.Body.IP, DurationMinutes: in.Body.DurationMinutes, Note: in.Body.Note}, in.DryRun)
		if err != nil {
			return nil, scannerError(ctx, d, err)
		}
		out := &blockIPOutput{}
		out.Body.Block, out.Body.Replaced, out.Body.DryRun = blockResponse(b, d.Now()), replaced, in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "unblock-ip", Method: http.MethodDelete, Path: "/api/v1/scanner/blocks/{id}",
		Summary: "Unblock an IP address", Tags: []string{tag},
		Description: "Releases an active block at once and clears the address's score. 404 not_found for an unknown or already released block. " +
			"While CrowdSec is on, npme also deletes the CrowdSec decisions whose value is exactly this address or range at the Local API " +
			"with the machine login and drops a queued alert push of it; the result is in crowdsec (the unblock succeeds also when that fails). " +
			"Recorded in the audit log as scanner.ip_unblocked (with crowdsec_deleted). Needs scanner:write on all resources. " +
			"On a fleet controller the ID of a fleet block ends it on every instance (scanner.fleet_block_ended), also when this instance holds no " +
			"copy of it; on a managed instance a fleet block copy cannot be released (409 fleet_managed).",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *unblockIPInput) (*unblockIPOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		if d.Fleet != nil {
			if out, ok, err := unblockFleet(ctx, d, p, in); ok || err != nil {
				return out, err
			}
		}
		var cs *unblockCrowdSecBody
		b, err := d.Scanner.UnblockWith(ctx, p, in.ip, in.ID, in.DryRun, func(b scanner.Block) map[string]any {
			cs = d.unblockCrowdSec(ctx, b)
			if cs == nil {
				return nil
			}
			return map[string]any{"crowdsec_deleted": cs.Deleted}
		})
		if err != nil {
			return nil, scannerError(ctx, d, err)
		}
		out := &unblockIPOutput{}
		out.Body.Block, out.Body.CrowdSec, out.Body.DryRun = blockResponse(b, d.Now()), cs, in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-scanner-settings", Method: http.MethodGet, Path: "/api/v1/settings/scanner",
		Summary: "Get the scanner blocker settings", Tags: []string{tag},
		Description: "This instance's stored settings, the built-in patterns and user agents, and in a fleet the rules the controller " +
			"shares (fleet_rules; used instead of the rule fields) with the rules turned off here (rule_overrides). " +
			"get-scanner-rules has the settings in use. Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*scannerSettingsOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		s, invalid := d.Scanner.Settings()
		return &scannerSettingsOutput{Body: scannerSettingsResponse(d.Scanner, s, invalid)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-scanner-settings", Method: http.MethodPut, Path: "/api/v1/settings/scanner",
		Summary: "Change the scanner blocker settings", Tags: []string{tag},
		Description: "Replaces all settings and returns the saved settings (patterns lowercased, allow_cidrs canonical); with dry_run=true it only " +
			"validates them and saves nothing. A rule object (host_sweep, default_server, no_user_agent, user_agents, honeypot, request_rate, rate_limit) that is left out keeps its stored value. " +
			"A change of request_rate re-renders the nginx config in the background (nginx -t and a reload; a config nginx rejects keeps the old one and raises nginx.reload_failed). " +
			"A change that would need more than 16 different request rates (the global rate and the own rates of the hosts) answers 422 invalid_input, also as a dry run. " +
			"While this instance uses the rules shared by the fleet controller, a change of a rule field is 409 fleet_managed " +
			"(never_block_private and allow_cidrs stay editable). Takes effect at once. Recorded in the audit log as settings.scanner_updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateScannerSettingsInput) (*updateScannerSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		cur, _ := d.Scanner.Settings()
		saved, err := d.Scanner.UpdateSettings(ctx, p, in.ip, scannerSettingsOf(in.Body, cur), in.DryRun)
		if errors.Is(err, scanner.ErrFleetManaged) {
			return nil, fleetRulesManaged()
		}
		if errors.Is(err, scanner.ErrTooManyRates) {
			return nil, scannerError(ctx, d, err)
		}
		if err != nil {
			return nil, errorSettingsError(ctx, d, "update scanner settings", err)
		}
		out := &updateScannerSettingsOutput{}
		out.Body.ScannerSettingsOutputBody, out.Body.DryRun = scannerSettingsResponse(d.Scanner, saved, false), in.DryRun
		return out, nil
	})

	registerScannerAllow(h, d)
	registerScannerRules(h, d)
	registerResponses(h, d)
}

type scannerRuleBody struct {
	ID        string `json:"id" enum:"attack_paths,many_404s,host_sweep,default_server,no_user_agent,user_agents,honeypot,request_rate,rate_limit"`
	Enabled   bool   `json:"enabled" doc:"The rule is on in the rules in use (this instance's own, or the ones the fleet controller shares), before rule_overrides"`
	OffHere   bool   `json:"off_here" doc:"The rule is turned off on this instance (only while the shared rules are used)"`
	Hits24h   int    `json:"hits_24h" doc:"Hits of the rule since since (counted in memory: a restart starts at zero); request_rate: the requests nginx limited (429 and 503), rate_limit: the addresses that reached the threshold"`
	Blocks24h int    `json:"blocks_24h" doc:"Blocks of this instance with reason rule:<id> in the last 24 hours (honeypot: reasons honeypot:<domain> and fleet:honeypot:<domain>)"`
}

type getScannerRulesOutput struct {
	Body struct {
		Source     string                 `json:"source" enum:"local,fleet" doc:"local: this instance's own rules; fleet: the rules the fleet controller shares"`
		Controller string                 `json:"controller" doc:"Name of the controller that shares the rules (source fleet)"`
		Overrides  []string               `json:"overrides" doc:"Rules turned off on this instance (they apply only while the shared rules are used)"`
		Since      time.Time              `json:"since" doc:"Start of the counters: the start of npme or 24 hours ago, whichever is later"`
		Rules      []scannerRuleBody      `json:"rules"`
		Settings   ScannerSettingsBody    `json:"settings" doc:"The scanner settings in use: this instance's settings with the shared rules and the overrides applied"`
		Limits     []scannerHostLimitBody `json:"limits" doc:"Hosts whose requests nginx limited since since (most first; counted in memory): answers 429 of a request rate and 503 of a connection limit"`
		Honeypots  []scannerHoneypotBody  `json:"honeypots" doc:"The enabled honeypot hosts with their counters since since (counted in memory), ordered by first domain"`
	}
}

type scannerHoneypotBody struct {
	HostID      string     `json:"host_id"`
	Domains     []string   `json:"domains"`
	Hits24h     int        `json:"hits_24h" doc:"Requests to the honeypot (not ACME challenges, not requests of addresses that were blocked already)"`
	LastHitAt   *time.Time `json:"last_hit_at" required:"false" doc:"Time of the last request; null when there was none since npme started"`
	WouldBan24h int        `json:"would_ban_24h" doc:"Addresses of the never-block set that would have been banned (each counted at most once per hour; the container log names them)"`
}

type scannerHostLimitBody struct {
	HostID         string `json:"host_id" doc:"The host; empty for the default server (a Host no host serves)"`
	RateLimited24h int    `json:"rate_limited_24h" doc:"Answers 429 of a request rate"`
	ConnLimited24h int    `json:"conn_limited_24h" doc:"Answers 503 of a connection limit"`
}

type updateScannerRuleOverridesInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the overrides without saving them"`
	Body   struct {
		Off []string `json:"off" maxItems:"20" doc:"Rule IDs to turn off on this instance: attack_paths, many_404s, host_sweep, default_server, no_user_agent, user_agents, honeypot, request_rate, rate_limit"`
	}
}

type updateScannerRuleOverridesOutput struct {
	Body struct {
		Off    []string `json:"off" doc:"The rules turned off on this instance"`
		DryRun bool     `json:"dry_run" doc:"true when the overrides were only validated and not saved"`
	}
}

// registerScannerRules adds get-scanner-rules and update-scanner-rule-overrides.
func registerScannerRules(h huma.API, d Deps) {
	const tag = "scanner"
	read, settings := authz.ScopeLogsRead, authz.ScopeSettingsWrite

	Register(h, huma.Operation{
		OperationID: "get-scanner-rules", Method: http.MethodGet, Path: "/api/v1/scanner/rules",
		Summary: "Get the blocking rules and their counters", Tags: []string{tag},
		Description: "Every blocking rule with whether it is on, whether it is turned off on this instance, its hits and its blocks of the last 24 hours, " +
			"where the rules come from (this instance or the fleet controller) and the scanner settings in use. Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*getScannerRulesOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		v, err := d.Scanner.Rules(ctx)
		if err != nil {
			return nil, scannerError(ctx, d, err)
		}
		out := &getScannerRulesOutput{}
		b := &out.Body
		b.Source, b.Controller, b.Overrides, b.Since = v.Source, v.Controller, orEmpty(v.Overrides), v.Since.UTC()
		if b.Source == "fleet" && b.Controller == "" && d.AllowSources != nil {
			_, _, b.Controller = d.AllowSources(ctx)
		}
		b.Rules = make([]scannerRuleBody, len(v.Items))
		for i, r := range v.Items {
			b.Rules[i] = scannerRuleBody{ID: r.ID, Enabled: r.Enabled, OffHere: r.OffHere, Hits24h: r.Hits24h, Blocks24h: r.Blocks24h}
		}
		b.Settings = scannerSettingsBody(d.Scanner.EffectiveSettings())
		b.Limits = make([]scannerHostLimitBody, len(v.Limits))
		for i, l := range v.Limits {
			b.Limits[i] = scannerHostLimitBody{HostID: l.HostID, RateLimited24h: l.RateLimited24h, ConnLimited24h: l.ConnLimited24h}
		}
		b.Honeypots = make([]scannerHoneypotBody, len(v.Honeypots))
		for i, x := range v.Honeypots {
			b.Honeypots[i] = scannerHoneypotBody{HostID: x.HostID, Domains: orEmpty(x.Domains), Hits24h: x.Hits24h, WouldBan24h: x.WouldBan24h}
			if x.LastHitAt > 0 {
				t := time.UnixMilli(x.LastHitAt).UTC()
				b.Honeypots[i].LastHitAt = &t
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-scanner-rule-overrides", Method: http.MethodPut, Path: "/api/v1/scanner/rules/overrides",
		Summary: "Turn shared blocking rules off on this instance", Tags: []string{tag},
		Description: "Replaces the list of rules turned off on this instance while it uses the rules shared by the fleet controller " +
			"(attack_paths turns off every path pattern, many_404s the 404 threshold, request_rate the global DoS defaults and the total (own host values stay), " +
			"rate_limit the flood ban, honeypot the honeypot bans (the honeypot hosts still answer), the others their rule). Without shared rules: 409 fleet_not_managed. " +
			"An unknown rule ID is 422 invalid_input, and so is a change that would need more than 16 different request rates (also as a dry run). Recorded in the audit log as scanner.rule_overrides_updated. Needs settings:write on all resources.",
	}, OpMeta{Scope: settings}, func(ctx context.Context, in *updateScannerRuleOverridesInput) (*updateScannerRuleOverridesOutput, error) {
		if err := requireGlobal(ctx, settings); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		err := d.Scanner.SetRuleOverrides(ctx, p, in.ip, in.Body.Off, in.DryRun)
		if errors.Is(err, scanner.ErrNoFleetRules) {
			return nil, Err(http.StatusConflict, "fleet_not_managed", "This instance does not use blocking rules shared by a fleet controller.",
				"Without shared rules, change the rules here directly.")
		}
		if err != nil {
			return nil, scannerError(ctx, d, err)
		}
		out := &updateScannerRuleOverridesOutput{}
		out.Body.Off, out.Body.DryRun = orEmpty(in.Body.Off), in.DryRun
		if !in.DryRun {
			out.Body.Off = orEmpty(d.Scanner.RuleOverrides())
		}
		return out, nil
	})
}

type scannerAllowEntryBody struct {
	CIDR         string     `json:"cidr" example:"198.51.100.0/24" doc:"Canonical form: an address is a /32 or /128. Empty for a hostname entry"`
	Hostname     string     `json:"hostname,omitempty" example:"home.example.org" doc:"A hostname entry: its addresses (resolved) are never blocked. Empty for an address entry"`
	Resolved     []string   `json:"resolved,omitempty" doc:"Hostname entry: the addresses of the last good answer (at most 16; kept when a later lookup fails)"`
	ResolvedAt   *time.Time `json:"resolved_at,omitempty" doc:"Hostname entry: time of the last good answer"`
	ResolveError string     `json:"resolve_error,omitempty" doc:"Hostname entry: why the last lookup failed (the last good addresses still apply)"`
	Source       string     `json:"source" enum:"local,fleet,shared,auto" doc:"local: this instance's allow list (allow_cidrs, allow_hosts); fleet: the fleet allow list of this controller; shared: shared by the fleet controller (change it there); auto: Fleet (automatic), an address of a fleet instance or of the controller (read-only)"`
	SharedBy     string     `json:"shared_by,omitempty" doc:"Name of the controller that shares the entry (source shared)"`
}

type listScannerAllowListOutput struct {
	Body struct {
		Entries      []scannerAllowEntryBody `json:"entries" doc:"local entries first, then fleet, shared and automatic entries"`
		Max          int                     `json:"max" doc:"Most address entries per list (local and fleet each)"`
		MaxHostnames int                     `json:"max_hostnames" doc:"Most hostname entries per list (local and fleet each)"`
	}
}

type addScannerAllowEntryInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the entry without saving it"`
	Body   struct {
		CIDR     string `json:"cidr,omitempty" required:"false" maxLength:"64" example:"203.0.113.9" doc:"IPv4 or IPv6 address or CIDR (no host bits); exactly one of cidr and hostname"`
		Hostname string `json:"hostname,omitempty" required:"false" maxLength:"253" example:"home.example.org" doc:"A host name whose addresses are never blocked (e.g. a dynamic-DNS name); exactly one of cidr and hostname"`
		Fleet    bool   `json:"fleet,omitempty" doc:"Add the entry to the fleet allow list (fleet controller only)"`
	}
}

type addScannerAllowEntryOutput struct {
	Body struct {
		Entry          scannerAllowEntryBody `json:"entry"`
		Resolved       []string              `json:"resolved" doc:"Hostname entry: the addresses it resolved to (empty for an address entry or when the lookup failed without an earlier answer)"`
		Added          bool                  `json:"added" doc:"false when the entry was already in the list (nothing changed)"`
		ReleasedBlocks int                   `json:"released_blocks" doc:"Scanner blocks released because the entry is now never blocked (dry run: active blocks inside the entry). Always 0 with fleet: the blocks are released in the background within seconds."`
		CrowdSec       *unblockCrowdSecBody  `json:"crowdsec,omitempty" doc:"Present while CrowdSec is on (not on a dry run): the CrowdSec decisions of exactly this address or range that npme removed"`
		DryRun         bool                  `json:"dry_run" doc:"true when the entry was only validated and not saved"`
	}
}

type removeScannerAllowEntryInput struct {
	clientInfo
	CIDR     string `query:"cidr" maxLength:"64" example:"203.0.113.9" doc:"The entry (address or CIDR); exactly one of cidr and hostname"`
	Hostname string `query:"hostname" maxLength:"253" example:"home.example.org" doc:"The hostname entry; exactly one of cidr and hostname"`
	Fleet    bool   `query:"fleet" doc:"Remove the entry from the fleet allow list (fleet controller only)"`
	DryRun   bool   `query:"dry_run" doc:"Check the entry without removing it"`
}

type removeScannerAllowEntryOutput struct {
	Body struct {
		CIDR     string `json:"cidr" doc:"The removed entry (canonical form); empty for a hostname entry"`
		Hostname string `json:"hostname,omitempty" doc:"The removed hostname entry (canonical form)"`
		DryRun   bool   `json:"dry_run" doc:"true when the entry was only checked and not removed"`
	}
}

// hostEntry is the list row of a hostname entry with its resolved state.
func hostEntry(d Deps, name, source, sharedBy string) scannerAllowEntryBody {
	e := scannerAllowEntryBody{Hostname: name, Source: source, SharedBy: sharedBy}
	r := d.Scanner.HostResult(name)
	setResolved(&e, r)
	return e
}

// setResolved fills the resolve fields of a hostname entry.
func setResolved(e *scannerAllowEntryBody, r hostwatch.Result) {
	e.Resolved = addrStrings(r.Addrs)
	if !r.At.IsZero() {
		t := r.At.UTC()
		e.ResolvedAt = &t
	}
	e.ResolveError = r.Err
}

func addrStrings(l []netip.Addr) []string {
	out := make([]string, len(l))
	for i, a := range l {
		out[i] = a.String()
	}
	return out
}

// autoEntryProblem is the answer to a change of an automatic fleet address.
func autoEntryProblem() error {
	return Err(http.StatusConflict, "fleet_managed", "Added by the fleet automatically.",
		"The addresses of the fleet's instances and of the controller are never blocked; they go away when the instance leaves the fleet.")
}

// oneAllowTarget checks that exactly one of cidr and hostname is set.
func oneAllowTarget(cidr, hostname string) error {
	if (cidr == "") == (hostname == "") {
		return invalidAnalyticsInput("cidr", "set exactly one of cidr and hostname")
	}
	return nil
}

type forgetScannerSuspectInput struct {
	clientInfo
	IP     string `path:"ip" maxLength:"64" example:"203.0.113.9"`
	DryRun bool   `query:"dry_run" doc:"Check the address without forgetting it"`
}

type forgetScannerSuspectOutput struct {
	Body struct {
		IP     string `json:"ip" doc:"The forgotten address (canonical form)"`
		DryRun bool   `json:"dry_run" doc:"true when the address was only checked"`
	}
}

// unblockFleet is unblock-ip of a fleet block ID on a fleet controller (ok false: not a fleet block here). It ends the
// fleet block and removes the CrowdSec decisions of exactly its target like a local unblock (not on a dry run).
func unblockFleet(ctx context.Context, d Deps, p authz.Principal, in *unblockIPInput) (*unblockIPOutput, bool, error) {
	fb, ok, err := d.Fleet.FleetBlock(ctx, in.ID)
	if err != nil {
		return nil, true, scannerError(ctx, d, err)
	}
	if !ok {
		return nil, false, nil
	}
	out := &unblockIPOutput{}
	if in.DryRun {
		out.Body.Block, out.Body.DryRun = fleetBlockResponse(fb, true, d.Fleet.Name(ctx)), true
		return out, true, nil
	}
	var cs *unblockCrowdSecBody
	fb, err = d.Fleet.EndFleetBlock(fleet.WithAuditIP(ctx, in.ip), p, in.ID, func(b fleetstore.FleetBlock) map[string]any {
		addr, net, err := scanner.ParseTarget(b.Target)
		if err != nil {
			return nil
		}
		if !net.IsValid() {
			net = netip.PrefixFrom(addr, addr.BitLen())
		}
		if cs = d.unblockCrowdSecTarget(ctx, net); cs == nil {
			return nil
		}
		return map[string]any{"crowdsec_deleted": cs.Deleted}
	})
	if err != nil {
		return nil, true, scannerError(ctx, d, err)
	}
	out.Body.Block, out.Body.CrowdSec = fleetBlockResponse(fb, false, d.Fleet.Name(ctx)), cs
	out.Body.Block.ReleasedAt, out.Body.Block.ReleasedBy = d.Now(), cmp.Or(p.Label, string(p.Kind))
	return out, true, nil
}

// fleetAllowWrongRole is the answer to fleet=true where the fleet allow list is not served.
func fleetAllowWrongRole() error {
	return Err(http.StatusConflict, "fleet_wrong_role", "The fleet allow list is kept on the fleet controller.",
		"Change it on the fleet controller, or leave fleet off to change this instance's allow list.")
}

// addFleetAllow is add-scanner-allow-entry with fleet=true: the entry goes into the fleet allow list of this controller.
// While CrowdSec is on, its decisions of exactly the entry are removed like for a local entry (not on a dry run), and
// the result is part of the audit entry scanner.allow_added.
func addFleetAllow(ctx context.Context, d Deps, p authz.Principal, in *addScannerAllowEntryInput) (*addScannerAllowEntryOutput, error) {
	if d.Fleet == nil {
		return nil, fleetAllowWrongRole()
	}
	var cs *unblockCrowdSecBody
	cidr, added, err := d.Fleet.AddFleetAllow(fleet.WithAuditIP(ctx, in.ip), p, in.Body.CIDR, in.DryRun, func(target netip.Prefix, added bool) map[string]any {
		cs = d.unblockCrowdSecTarget(ctx, target)
		return crowdSecAllowDetails(cs, added)
	})
	if errors.Is(err, fleet.ErrWrongRole) {
		return nil, fleetAllowWrongRole()
	}
	if err != nil {
		return nil, allowListError(ctx, d, err)
	}
	out := &addScannerAllowEntryOutput{}
	b := &out.Body
	b.Entry, b.Added, b.CrowdSec, b.DryRun = scannerAllowEntryBody{CIDR: cidr, Source: "fleet"}, added, cs, in.DryRun
	b.Resolved = []string{}
	return out, nil
}

// addAllowHost is add-scanner-allow-entry with a hostname: into this instance's allow_hosts, or with fleet=true into
// the fleet allow list of this controller. The name is resolved at once (5 s); the answer carries its addresses.
func addAllowHost(ctx context.Context, d Deps, p authz.Principal, in *addScannerAllowEntryInput) (*addScannerAllowEntryOutput, error) {
	out := &addScannerAllowEntryOutput{}
	b := &out.Body
	b.DryRun = in.DryRun
	if in.Body.Fleet {
		if d.Fleet == nil {
			return nil, fleetAllowWrongRole()
		}
		name, added, err := d.Fleet.AddFleetAllowHost(fleet.WithAuditIP(ctx, in.ip), p, in.Body.Hostname, in.DryRun)
		if errors.Is(err, fleet.ErrWrongRole) {
			return nil, fleetAllowWrongRole()
		}
		if err != nil {
			return nil, allowListError(ctx, d, err)
		}
		r := d.Scanner.ResolveHost(context.WithoutCancel(ctx), name)
		b.Entry, b.Added = scannerAllowEntryBody{Hostname: name, Source: "fleet"}, added
		setResolved(&b.Entry, r)
		b.Resolved = addrStrings(r.Addrs)
		return out, nil
	}
	name, added, r, released, err := d.Scanner.AddAllowHost(ctx, p, in.ip, in.Body.Hostname, in.DryRun)
	if err != nil {
		return nil, allowListError(ctx, d, err)
	}
	b.Entry, b.Added, b.ReleasedBlocks = scannerAllowEntryBody{Hostname: name, Source: "local"}, added, released
	setResolved(&b.Entry, r)
	b.Resolved = addrStrings(r.Addrs)
	return out, nil
}

// crowdSecAllowDetails are the audit details of the CrowdSec delete after an allow-list add: nil when nothing changed
// at CrowdSec for an entry that was already in the list (or CrowdSec is off).
func crowdSecAllowDetails(cs *unblockCrowdSecBody, added bool) map[string]any {
	if cs == nil || (!added && cs.Deleted == 0 && cs.Error == "") {
		return nil
	}
	details := map[string]any{"crowdsec_deleted": cs.Deleted}
	if cs.Error != "" {
		details["crowdsec_error"] = cs.Error
	}
	return details
}

// allowListError maps an error of an allow-list change; unknown errors are logged and become a 500.
func allowListError(ctx context.Context, d Deps, err error) error {
	var verr *hosts.ValidationError
	switch {
	case errors.As(err, &verr):
		return invalidAnalyticsInput(verr.Field, verr.Reason)
	case errors.Is(err, hosts.ErrNotFound):
		return Err(http.StatusNotFound, "not_found", "The allow list has no such entry.",
			"List the entries with GET /api/v1/scanner/allow-list.")
	}
	if ctx.Err() == nil {
		d.Log.Error("scanner allow list", "error", err)
	}
	return internalError()
}

// isAutoEntry reports whether target is one of the automatic fleet addresses.
func isAutoEntry(d Deps, target netip.Prefix) bool {
	for _, a := range d.Scanner.FleetAuto() {
		if p, err := scanner.AllowEntry(a); err == nil && p == target {
			return true
		}
	}
	return false
}

// removeAllowHost is remove-scanner-allow-entry with a hostname.
func removeAllowHost(ctx context.Context, d Deps, p authz.Principal, in *removeScannerAllowEntryInput) (*removeScannerAllowEntryOutput, error) {
	name, err := scanner.AllowHost(in.Hostname)
	if err != nil {
		return nil, allowListError(ctx, d, err)
	}
	if in.Fleet {
		if d.Fleet == nil {
			return nil, fleetAllowWrongRole()
		}
		err = d.Fleet.RemoveFleetAllowHost(fleet.WithAuditIP(ctx, in.ip), p, name, in.DryRun)
	} else {
		err = d.Scanner.RemoveAllowHost(ctx, p, in.ip, name, in.DryRun)
	}
	if errors.Is(err, fleet.ErrWrongRole) {
		return nil, fleetAllowWrongRole()
	}
	if errors.Is(err, hosts.ErrNotFound) && !in.Fleet && d.AllowHostSources != nil {
		fleetHosts, sharedHosts := d.AllowHostSources(ctx)
		if slices.Contains(sharedHosts, name) {
			return nil, fleetManagedProblem()
		}
		if slices.Contains(fleetHosts, name) {
			return nil, Err(http.StatusNotFound, "not_found", "The allow list of this instance has no such entry; it is in the fleet allow list.",
				"Remove it from the fleet allow list with fleet=true.")
		}
	}
	if err != nil {
		return nil, allowListError(ctx, d, err)
	}
	out := &removeScannerAllowEntryOutput{}
	out.Body.Hostname, out.Body.DryRun = name, in.DryRun
	return out, nil
}

// registerScannerAllow adds the allow-list operations and forget-scanner-suspect.
func registerScannerAllow(h huma.API, d Deps) {
	const tag = "scanner"
	read, settings, write := authz.ScopeLogsRead, authz.ScopeSettingsWrite, authz.ScopeScannerWrite

	Register(h, huma.Operation{
		OperationID: "list-scanner-allow-list", Method: http.MethodGet, Path: "/api/v1/scanner/allow-list",
		Summary: "List the scanner allow list", Tags: []string{tag},
		Description: "The addresses, CIDRs and host names that are never blocked by the scanner blocker or CrowdSec: this instance's allow_cidrs and allow_hosts (local) " +
			"and, in a fleet, the fleet allow list (fleet, on the controller) or the entries the controller shares (shared), and the automatic fleet addresses " +
			"(auto: the addresses of the fleet's instances and of the controller, read-only). A hostname entry carries its resolved addresses (the last good answer, " +
			"kept when a lookup fails), resolved_at and resolve_error. " +
			"Loopback, trusted proxies and private addresses are never blocked anyway and are not listed. Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*listScannerAllowListOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		set, _ := d.Scanner.Settings()
		out := &listScannerAllowListOutput{}
		out.Body.Max, out.Body.MaxHostnames = scanner.MaxAllowCIDRs, scanner.MaxAllowHosts
		out.Body.Entries = make([]scannerAllowEntryBody, 0, len(set.AllowCIDRs)+len(set.AllowHosts))
		for _, c := range set.AllowCIDRs {
			out.Body.Entries = append(out.Body.Entries, scannerAllowEntryBody{CIDR: c, Source: "local"})
		}
		for _, n := range set.AllowHosts {
			out.Body.Entries = append(out.Body.Entries, hostEntry(d, n, "local", ""))
		}
		var controller string
		if d.AllowSources != nil {
			var fleetList, shared []string
			fleetList, shared, controller = d.AllowSources(ctx)
			for _, c := range fleetList {
				out.Body.Entries = append(out.Body.Entries, scannerAllowEntryBody{CIDR: c, Source: "fleet"})
			}
			for _, c := range shared {
				out.Body.Entries = append(out.Body.Entries, scannerAllowEntryBody{CIDR: c, Source: "shared", SharedBy: controller})
			}
		}
		if d.AllowHostSources != nil {
			fleetHosts, sharedHosts := d.AllowHostSources(ctx)
			for _, n := range fleetHosts {
				out.Body.Entries = append(out.Body.Entries, hostEntry(d, n, "fleet", ""))
			}
			for _, n := range sharedHosts {
				out.Body.Entries = append(out.Body.Entries, hostEntry(d, n, "shared", controller))
			}
		}
		for _, a := range d.Scanner.FleetAuto() {
			if p, err := scanner.AllowEntry(a); err == nil {
				out.Body.Entries = append(out.Body.Entries, scannerAllowEntryBody{CIDR: p.String(), Source: "auto"})
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "add-scanner-allow-entry", Method: http.MethodPost, Path: "/api/v1/scanner/allow-list",
		Summary: "Allow an address (never block it)", Tags: []string{tag},
		Description: "Adds an address or CIDR to this instance's allow list (allow_cidrs, at most 100 entries; 422 invalid_input above). " +
			"npme releases the scanner blocks inside it at once (released_blocks; a range block within about 10 seconds) and never blocks it again. " +
			"While CrowdSec is on, npme also deletes the CrowdSec decisions whose value is exactly this address or range at the Local API with the machine login; " +
			"the result is in crowdsec (also when the entry was already in the list; the entry is saved also when that fails). " +
			"An entry already in the list changes nothing (added false). fleet=true adds it to the fleet allow list (fleet controller only, else 409 fleet_wrong_role; " +
			"at most 100 entries): it applies on this controller at once and on the instances it is shared with (update-fleet-share kind allow_list) at their next sync. " +
			"Recorded in the audit log as scanner.allow_added (with crowdsec_deleted and crowdsec_error; for an entry already in the list with added false, " +
			"and only when CrowdSec deleted decisions or failed). " +
			"Instead of cidr, hostname (at most 253 characters, at most 20 hostname entries per list) adds a host name whose addresses are never blocked: npme resolves it at once " +
			"(resolved; then every 5 minutes, keeping the last good answer) and releases the blocks of its addresses. Both or neither of cidr and hostname: 422 invalid_input. " +
			"Needs settings:write on all resources.",
	}, OpMeta{Scope: settings}, func(ctx context.Context, in *addScannerAllowEntryInput) (*addScannerAllowEntryOutput, error) {
		if err := requireGlobal(ctx, settings); err != nil {
			return nil, err
		}
		if err := oneAllowTarget(in.Body.CIDR, in.Body.Hostname); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		if in.Body.Hostname != "" {
			return addAllowHost(ctx, d, p, in)
		}
		if in.Body.Fleet {
			return addFleetAllow(ctx, d, p, in)
		}
		var cs *unblockCrowdSecBody
		cidr, added, released, err := d.Scanner.AddAllowWith(ctx, p, in.ip, in.Body.CIDR, in.DryRun, func(target netip.Prefix, added bool) map[string]any {
			cs = d.unblockCrowdSecTarget(ctx, target)
			return crowdSecAllowDetails(cs, added)
		})
		if err != nil {
			return nil, allowListError(ctx, d, err)
		}
		out := &addScannerAllowEntryOutput{}
		b := &out.Body
		b.Entry, b.Added, b.ReleasedBlocks, b.CrowdSec, b.DryRun = scannerAllowEntryBody{CIDR: cidr, Source: "local"}, added, released, cs, in.DryRun
		b.Resolved = []string{}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "remove-scanner-allow-entry", Method: http.MethodDelete, Path: "/api/v1/scanner/allow-list",
		Summary: "Remove an entry from the scanner allow list", Tags: []string{tag},
		Description: "Removes an address or CIDR from this instance's allow list; the address can be blocked again from its next scored request " +
			"(released blocks are not restored). 404 not_found when the entry is not in the list; an entry shared by the fleet controller " +
			"gives 409 fleet_managed. fleet=true removes it from the fleet allow list (fleet controller only, else 409 fleet_wrong_role). " +
			"hostname= instead of cidr= removes a hostname entry (exactly one of them, else 422 invalid_input). An automatic fleet address gives 409 fleet_managed. " +
			"Recorded in the audit log as scanner.allow_removed. Needs settings:write on all resources.",
	}, OpMeta{Scope: settings}, func(ctx context.Context, in *removeScannerAllowEntryInput) (*removeScannerAllowEntryOutput, error) {
		if err := requireGlobal(ctx, settings); err != nil {
			return nil, err
		}
		if err := oneAllowTarget(in.CIDR, in.Hostname); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		if in.Hostname != "" {
			return removeAllowHost(ctx, d, p, in)
		}
		target, err := scanner.AllowEntry(in.CIDR)
		if err != nil {
			return nil, allowListError(ctx, d, err)
		}
		if in.Fleet {
			if d.Fleet == nil {
				return nil, fleetAllowWrongRole()
			}
			err = d.Fleet.RemoveFleetAllow(fleet.WithAuditIP(ctx, in.ip), p, in.CIDR, in.DryRun)
		} else {
			err = d.Scanner.RemoveAllow(ctx, p, in.ip, in.CIDR, in.DryRun)
		}
		if errors.Is(err, fleet.ErrWrongRole) {
			return nil, fleetAllowWrongRole()
		}
		if errors.Is(err, hosts.ErrNotFound) && !in.Fleet && d.AllowSources != nil {
			fleetList, shared, _ := d.AllowSources(ctx)
			if slices.Contains(shared, target.String()) {
				return nil, fleetManagedProblem()
			}
			if slices.Contains(fleetList, target.String()) {
				return nil, Err(http.StatusNotFound, "not_found", "The allow list of this instance has no such entry; it is in the fleet allow list.",
					"Remove it from the fleet allow list with fleet=true.")
			}
		}
		if errors.Is(err, hosts.ErrNotFound) && isAutoEntry(d, target) {
			return nil, autoEntryProblem()
		}
		if err != nil {
			return nil, allowListError(ctx, d, err)
		}
		out := &removeScannerAllowEntryOutput{}
		out.Body.CIDR, out.Body.DryRun = target.String(), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "forget-scanner-suspect", Method: http.MethodDelete, Path: "/api/v1/scanner/suspects/{ip}",
		Summary: "Forget a watched address", Tags: []string{tag},
		Description: "Drops the score of an address on the watch list (the scored addresses below the threshold in get-scanner-status); " +
			"its score starts at zero with its next hit. It does not allow the address (use add-scanner-allow-entry for that). " +
			"404 not_found when the address is not watched. Recorded in the audit log as scanner.suspect_forgotten. Needs scanner:write on all resources.",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *forgetScannerSuspectInput) (*forgetScannerSuspectOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		a, err := netip.ParseAddr(in.IP)
		if err != nil {
			return nil, invalidAnalyticsInput("ip", "must be an IP address")
		}
		a = a.WithZone("").Unmap()
		p, _ := authz.FromContext(ctx)
		ok, err := d.Scanner.Forget(ctx, p, in.ip, a, in.DryRun)
		if err != nil {
			return nil, scannerError(ctx, d, err)
		}
		if !ok {
			return nil, Err(http.StatusNotFound, "not_found", "The address is not on the watch list.",
				"Get the watched addresses with GET /api/v1/scanner/status (suspects).")
		}
		out := &forgetScannerSuspectOutput{}
		out.Body.IP, out.Body.DryRun = a.String(), in.DryRun
		return out, nil
	})
}

type checkIPBlockInput struct {
	IP string `query:"ip" required:"true" maxLength:"64" example:"203.0.113.9" doc:"The address to check"`
}

type checkIPBlockOutput struct {
	Body struct {
		IP              string                 `json:"ip" doc:"The checked address (canonical form)"`
		Blocked         bool                   `json:"blocked" doc:"True when nginx closes the address's connections: an active scanner block or an applied CrowdSec ban covers it"`
		NeverBlocked    bool                   `json:"never_blocked" doc:"True when the address is never blocked (loopback, trusted proxy, allow list or, while never_block_private is on, private)"`
		Scanner         []scannerBlockBody     `json:"scanner" doc:"Active scanner blocks that cover the address (its own block and range blocks), newest first"`
		CrowdSec        []crowdsecDecisionBody `json:"crowdsec" doc:"Current CrowdSec decisions that cover the address, newest first (empty while CrowdSec is off)"`
		CrowdSecBlocked bool                   `json:"crowdsec_blocked" doc:"True when an applied CrowdSec ban blocks the address"`
		Captcha         bool                   `json:"captcha" doc:"True when an applied CrowdSec captcha decision shows the address the captcha page"`
	}
}

// registerBlockCheck adds check-ip-block: why an address is blocked (scanner and CrowdSec).
func registerBlockCheck(h huma.API, d Deps) {
	read := authz.ScopeLogsRead
	Register(h, huma.Operation{
		OperationID: "check-ip-block", Method: http.MethodGet, Path: "/api/v1/scanner/check",
		Summary: "Check whether an address is blocked", Tags: []string{"scanner"},
		Description: "The active scanner blocks (address and range blocks) and the current CrowdSec decisions that cover the address, " +
			"and whether it is never blocked. Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *checkIPBlockInput) (*checkIPBlockOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		a, err := netip.ParseAddr(in.IP)
		if err != nil {
			return nil, invalidAnalyticsInput("ip", "must be an IP address")
		}
		a = a.WithZone("").Unmap()
		blocks, never, err := d.Scanner.Covering(ctx, a)
		if err != nil {
			return nil, scannerError(ctx, d, err)
		}
		out := &checkIPBlockOutput{}
		b := &out.Body
		b.IP, b.NeverBlocked = a.String(), never
		now := d.Now()
		b.Scanner = make([]scannerBlockBody, len(blocks))
		for i, x := range blocks {
			b.Scanner[i] = blockResponse(x, now)
			b.Blocked = b.Blocked || x.Active(now)
		}
		b.CrowdSec = []crowdsecDecisionBody{}
		if d.CrowdSec != nil {
			list, _ := d.CrowdSec.List(crowdsec.DecisionFilter{IP: a.String(), Limit: 100})
			for _, x := range list {
				b.CrowdSec = append(b.CrowdSec, crowdsecDecisionOf(x))
				if x.Applied && strings.EqualFold(x.Type, crowdsec.TypeBan) {
					b.CrowdSecBlocked = true
				}
				if x.Applied && strings.EqualFold(x.Type, crowdsec.TypeCaptcha) {
					b.Captcha = true
				}
			}
		}
		b.Blocked = b.Blocked || b.CrowdSecBlocked
		return out, nil
	})
}

// Batch block lookup (F6 goal 13): the analytics badges "Blocked", "Was blocked" and "Blocked UA".
const (
	maxCheckAddrs    = 500
	maxCheckUALength = 1024
	checkPerMinute   = 30
)

type checkIPBlocksInput struct {
	Body struct {
		IPs        []string `json:"ips" maxItems:"500" doc:"Addresses to check (at most 500); a value that is not an address is answered with state invalid"`
		UserAgents []string `json:"user_agents,omitempty" maxItems:"500" doc:"User agents to check against the blocked user-agent list (at most 500, each at most 1024 characters)"`
	}
}

type ipBlockSourceBody struct {
	Kind    string `json:"kind" enum:"scanner,fleet,crowdsec" doc:"scanner (a block of this instance), fleet (a copy of a fleet block) or crowdsec (a decision)"`
	Reason  string `json:"reason" doc:"The block reason (manual, rule:<rule>, honeypot:<domain>, fleet:<…>) or, for CrowdSec, the scenario"`
	ID      string `json:"id" doc:"Block ID, or the CrowdSec decision ID (history row ID for an ended decision)"`
	Until   int64  `json:"until" doc:"End of the block (unix ms); 0 = until unblocked"`
	EndedAt int64  `json:"ended_at" doc:"When it ended (unix ms); 0 while active"`
}

type ipBlockStateBody struct {
	IP      string              `json:"ip" doc:"The address as sent"`
	State   string              `json:"state" enum:"blocked,was_blocked,none,invalid" doc:"blocked: an active scanner block (address or range) or an applied CrowdSec ban or captcha decision covers it; was_blocked: a block of exactly this address or a CrowdSec decision of this value ended in the last 30 days; invalid: not an address"`
	Sources []ipBlockSourceBody `json:"sources" doc:"The active blocks (blocked) or the ended ones (was_blocked), newest first"`
}

type uaMatchBody struct {
	UA      string `json:"ua" doc:"The user agent as sent"`
	Pattern string `json:"pattern" doc:"The blocked pattern it contains"`
	Ban     bool   `json:"ban" doc:"A hit blocks the address at once"`
	Builtin bool   `json:"builtin" doc:"A built-in pattern"`
}

type checkIPBlocksOutput struct {
	Body struct {
		IPs        []ipBlockStateBody `json:"ips"`
		UserAgents []uaMatchBody      `json:"user_agents" doc:"Only the user agents that match an active blocked pattern"`
	}
}

// minuteLimiter allows n calls per key in any minute (sliding window).
type minuteLimiter struct {
	mu   sync.Mutex
	n    int
	hits map[string][]time.Time
}

func (l *minuteLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil {
		l.hits = map[string][]time.Time{}
	}
	cut := now.Add(-time.Minute)
	if len(l.hits) > 1000 {
		for k, v := range l.hits {
			if len(v) == 0 || !v[len(v)-1].After(cut) {
				delete(l.hits, k)
			}
		}
	}
	v := l.hits[key]
	for len(v) > 0 && !v[0].After(cut) {
		v = v[1:]
	}
	if len(v) >= l.n {
		l.hits[key] = v
		return false
	}
	l.hits[key] = append(v, now)
	return true
}

// registerBlockChecks adds check-ip-blocks: the block state of up to 500 addresses and user agents at once.
func registerBlockChecks(h huma.API, d Deps) {
	read := authz.ScopeLogsRead
	lim := &minuteLimiter{n: checkPerMinute}
	Register(h, huma.Operation{
		OperationID: "check-ip-blocks", Method: http.MethodPost, Path: "/api/v1/scanner/check",
		Summary: "Check the block state of many addresses and user agents", Tags: []string{"scanner"},
		Description: "Read-only (POST only for the body; nothing is changed or audited). For each address: blocked (an active scanner block of the address " +
			"or a range containing it, a fleet copy, or an applied CrowdSec ban or captcha decision), was_blocked (a block of exactly this address released or " +
			"expired in the last 30 days, or a CrowdSec history row of this value that ended then; ranges that ended are not checked) or none; a value that is " +
			"not an address is invalid. For each user agent that the blocked user-agent list refuses: the matching pattern. At most 500 addresses and 500 user " +
			"agents (422 invalid_input), at most 30 calls per minute per user or token (429 rate_limited). Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *checkIPBlocksInput) (*checkIPBlocksOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		if len(in.Body.IPs) > maxCheckAddrs || len(in.Body.UserAgents) > maxCheckAddrs {
			return nil, invalidAnalyticsInput("ips", "at most 500 addresses and 500 user agents")
		}
		for i, ua := range in.Body.UserAgents {
			if len(ua) > maxCheckUALength {
				return nil, invalidAnalyticsInput(fmt.Sprintf("user_agents[%d]", i), "at most 1024 characters")
			}
		}
		p, _ := authz.FromContext(ctx)
		if !lim.allow(streamKey(p), d.Now()) {
			return nil, Err(http.StatusTooManyRequests, "rate_limited", "At most 30 block checks per minute.", "Wait a minute and try again.")
		}
		now := d.Now()
		addrs := make([]netip.Addr, 0, len(in.Body.IPs))
		parsed := make([]netip.Addr, len(in.Body.IPs))
		for i, v := range in.Body.IPs {
			if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil && a.Zone() == "" {
				parsed[i] = a.Unmap()
				addrs = append(addrs, parsed[i])
			}
		}
		blocks, err := d.Scanner.CheckBlocks(ctx, addrs)
		if err != nil {
			return nil, scannerError(ctx, d, err)
		}
		var cs map[netip.Addr][]crowdsec.DecisionView
		if d.CrowdSec != nil {
			cs = d.CrowdSec.ActiveFor(addrs)
		}
		// CrowdSec decisions of these values that ended in the last 30 days (only with analytics storage)
		csEnded := map[string][]analytics.CSItem{}
		if d.Analytics != nil && d.Analytics.CSHistory() != nil && len(addrs) > 0 {
			vals := make([]string, len(addrs))
			for i, a := range addrs {
				vals[i] = a.String()
			}
			rows, err := d.Analytics.CSHistory().ForValues(ctx, vals)
			if err != nil {
				d.Log.Error("check-ip-blocks: crowdsec history", "error", err)
			}
			since := now.Add(-30 * 24 * time.Hour).UnixMilli()
			for _, r := range rows {
				if !r.Active && r.EndedAt >= since {
					csEnded[r.Value] = append(csEnded[r.Value], r)
				}
			}
		}
		out := &checkIPBlocksOutput{}
		out.Body.IPs = make([]ipBlockStateBody, len(in.Body.IPs))
		for i, v := range in.Body.IPs {
			e := ipBlockStateBody{IP: v, State: "invalid", Sources: []ipBlockSourceBody{}}
			a := parsed[i]
			if a.IsValid() {
				e.State = "none"
				ab := blocks[a]
				for _, b := range ab.Active {
					e.Sources = append(e.Sources, scannerSource(b, now))
				}
				for _, x := range cs[a] {
					e.Sources = append(e.Sources, ipBlockSourceBody{Kind: "crowdsec", Reason: x.Scenario, ID: strconv.FormatInt(x.ID, 10), Until: x.Until})
				}
				if len(e.Sources) > 0 {
					e.State = "blocked"
				} else {
					for _, b := range ab.Ended {
						e.Sources = append(e.Sources, scannerSource(b, now))
					}
					hist := csEnded[a.String()]
					for j := len(hist) - 1; j >= 0; j-- { // newest first
						r := hist[j]
						e.Sources = append(e.Sources, ipBlockSourceBody{Kind: "crowdsec", Reason: r.Scenario, ID: strconv.FormatInt(r.ID, 10),
							Until: r.Until, EndedAt: r.EndedAt})
					}
					if len(e.Sources) > 0 {
						e.State = "was_blocked"
					}
				}
			}
			out.Body.IPs[i] = e
		}
		out.Body.UserAgents = []uaMatchBody{}
		seen := map[string]bool{}
		for _, ua := range in.Body.UserAgents {
			if seen[ua] {
				continue
			}
			seen[ua] = true
			if m, ok := d.Scanner.MatchUserAgent(ua); ok {
				out.Body.UserAgents = append(out.Body.UserAgents, uaMatchBody{UA: ua, Pattern: m.Pattern, Ban: m.Ban, Builtin: m.Builtin})
			}
		}
		return out, nil
	})
}

// scannerSource is the source of a scanner block: kind fleet for a fleet copy.
func scannerSource(b scanner.Block, now time.Time) ipBlockSourceBody {
	s := ipBlockSourceBody{Kind: "scanner", Reason: b.Reason, ID: b.ID, Until: unixMS(b.ExpiresAt), EndedAt: unixMS(b.EndedAt(now))}
	if scanner.IsFleetReason(b.Reason) {
		s.Kind = "fleet"
	}
	return s
}
