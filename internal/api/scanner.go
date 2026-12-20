package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/crowdsec"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

type scannerBlockBody struct {
	ID         string    `json:"id" doc:"Empty in a dry run of a new block"`
	IP         string    `json:"ip" example:"203.0.113.9" doc:"The blocked address, or the blocked range in CIDR notation"`
	Reason     string    `json:"reason" doc:"auto (the scanner blocker) or manual"`
	Note       string    `json:"note"`
	Patterns   []string  `json:"patterns" doc:"Patterns the address hit, the most hits first (automatic blocks)"`
	HostIDs    []string  `json:"host_ids" doc:"Hosts the address hit (automatic blocks)"`
	Hits       int       `json:"hits" doc:"Pattern hits or 404 responses in the window that led to the block"`
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  string    `json:"created_by" doc:"auto, or the user or token that blocked the address"`
	ExpiresAt  time.Time `json:"expires_at,omitzero" doc:"Absent: blocked until unblocked"`
	ReleasedAt time.Time `json:"released_at,omitzero" doc:"Absent while the block is not released"`
	ReleasedBy string    `json:"released_by" doc:"expired, allow_list (the address became never-blocked: allow list, private networks or a trusted proxy), or the user or token that unblocked the address; empty while not released"`
	Active     bool      `json:"active" doc:"Not released and not expired"`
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
	BuiltinPatterns   bool     `json:"builtin_patterns" doc:"Use the built-in patterns (builtin)"`
	CustomPatterns    []string `json:"custom_patterns" example:"[\"/backup.zip\"]" doc:"Own patterns (at most 100): lowercase, start with / or *, * only as the first and/or last character, 2..200 characters. /a exact, /a* prefix, *a suffix, *a* contains."`
	IPv6PrefixBlock   string   `json:"ipv6_prefix_block,omitempty" enum:"off,64" doc:"off (default) or 64: an automatic block of an IPv6 address blocks its whole /64 (unless the /64 holds a never-blocked address). Absent: off."`
}

// ScannerSettingsOutputBody are the scanner blocker settings with the read state and the built-in patterns.
type ScannerSettingsOutputBody struct {
	ScannerSettingsBody
	StoredInvalid bool     `json:"stored_invalid" doc:"true when the stored settings could not be read: the blocker is off until valid settings are saved"`
	Builtin       []string `json:"builtin" doc:"The built-in patterns"`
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
	case errors.Is(err, scanner.ErrNotBlockable):
		return Err(http.StatusUnprocessableEntity, "ip_not_blockable",
			"This address is never blocked: loopback, trusted proxy, allow list or private network.",
			"Remove it from the allow list or turn off Never block private addresses in Settings → Scanner blocker; trusted proxy addresses can never be blocked.")
	case errors.As(err, &verr):
		return invalidAnalyticsInput(verr.Field, verr.Reason)
	case errors.Is(err, hosts.ErrNotFound):
		return Err(http.StatusNotFound, "not_found", "The block does not exist or is already released.",
			"List the active blocks with GET /api/v1/scanner/blocks to find the ID.")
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
	return scannerBlockBody{
		ID: b.ID, IP: b.Target(), Reason: b.Reason, Note: b.Note, Patterns: orEmpty(b.Patterns), HostIDs: orEmpty(b.HostIDs),
		Hits: b.Hits, CreatedAt: b.CreatedAt, CreatedBy: b.CreatedBy, ExpiresAt: b.ExpiresAt, ReleasedAt: b.ReleasedAt,
		ReleasedBy: b.ReleasedBy, Active: b.Active(now),
	}
}

func scannerSettingsResponse(s scanner.Settings, invalid bool) ScannerSettingsOutputBody {
	return ScannerSettingsOutputBody{ScannerSettingsBody: ScannerSettingsBody(s), StoredInvalid: invalid, Builtin: append([]string{}, scanner.Builtin...)}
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
			"Recorded in the audit log as scanner.ip_blocked. Needs scanner:write on all resources.",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *blockIPInput) (*blockIPOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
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
			"Recorded in the audit log as scanner.ip_unblocked (with crowdsec_deleted). Needs scanner:write on all resources.",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *unblockIPInput) (*unblockIPOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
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
		Description: "The settings and the built-in patterns. Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*scannerSettingsOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		s, invalid := d.Scanner.Settings()
		return &scannerSettingsOutput{Body: scannerSettingsResponse(s, invalid)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-scanner-settings", Method: http.MethodPut, Path: "/api/v1/settings/scanner",
		Summary: "Change the scanner blocker settings", Tags: []string{tag},
		Description: "Replaces all settings and returns the saved settings (patterns lowercased, allow_cidrs canonical); with dry_run=true it only " +
			"validates them and saves nothing. Takes effect at once. Recorded in the audit log as settings.scanner_updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateScannerSettingsInput) (*updateScannerSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		saved, err := d.Scanner.UpdateSettings(ctx, p, in.ip, scanner.Settings(in.Body), in.DryRun)
		if err != nil {
			return nil, errorSettingsError(ctx, d, "update scanner settings", err)
		}
		out := &updateScannerSettingsOutput{}
		out.Body.ScannerSettingsOutputBody, out.Body.DryRun = scannerSettingsResponse(saved, false), in.DryRun
		return out, nil
	})

	registerScannerAllow(h, d)
}

type scannerAllowEntryBody struct {
	CIDR     string `json:"cidr" example:"198.51.100.0/24" doc:"Canonical form: an address is a /32 or /128"`
	Source   string `json:"source" enum:"local,fleet,shared" doc:"local: this instance's allow list (allow_cidrs); fleet: the fleet allow list of this controller; shared: shared by the fleet controller (change it there)"`
	SharedBy string `json:"shared_by,omitempty" doc:"Name of the controller that shares the entry (source shared)"`
}

type listScannerAllowListOutput struct {
	Body struct {
		Entries []scannerAllowEntryBody `json:"entries" doc:"local entries first, then fleet and shared entries"`
		Max     int                     `json:"max" doc:"Most entries per list (local and fleet each)"`
	}
}

type addScannerAllowEntryInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the entry without saving it"`
	Body   struct {
		CIDR  string `json:"cidr" maxLength:"64" example:"203.0.113.9" doc:"IPv4 or IPv6 address or CIDR (no host bits)"`
		Fleet bool   `json:"fleet,omitempty" doc:"Add the entry to the fleet allow list (fleet controller only)"`
	}
}

type addScannerAllowEntryOutput struct {
	Body struct {
		Entry          scannerAllowEntryBody `json:"entry"`
		Added          bool                  `json:"added" doc:"false when the entry was already in the list (nothing changed)"`
		ReleasedBlocks int                   `json:"released_blocks" doc:"Scanner blocks released because the entry is now never blocked (dry run: active blocks inside the entry). Always 0 with fleet: the blocks are released in the background within seconds."`
		CrowdSec       *unblockCrowdSecBody  `json:"crowdsec,omitempty" doc:"Present while CrowdSec is on (not on a dry run): the CrowdSec decisions of exactly this address or range that npme removed"`
		DryRun         bool                  `json:"dry_run" doc:"true when the entry was only validated and not saved"`
	}
}

type removeScannerAllowEntryInput struct {
	clientInfo
	CIDR   string `query:"cidr" required:"true" maxLength:"64" example:"203.0.113.9" doc:"The entry (address or CIDR)"`
	Fleet  bool   `query:"fleet" doc:"Remove the entry from the fleet allow list (fleet controller only)"`
	DryRun bool   `query:"dry_run" doc:"Check the entry without removing it"`
}

type removeScannerAllowEntryOutput struct {
	Body struct {
		CIDR   string `json:"cidr" doc:"The removed entry (canonical form)"`
		DryRun bool   `json:"dry_run" doc:"true when the entry was only checked and not removed"`
	}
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

// registerScannerAllow adds the allow-list operations and forget-scanner-suspect.
func registerScannerAllow(h huma.API, d Deps) {
	const tag = "scanner"
	read, settings, write := authz.ScopeLogsRead, authz.ScopeSettingsWrite, authz.ScopeScannerWrite

	Register(h, huma.Operation{
		OperationID: "list-scanner-allow-list", Method: http.MethodGet, Path: "/api/v1/scanner/allow-list",
		Summary: "List the scanner allow list", Tags: []string{tag},
		Description: "The addresses and CIDRs that are never blocked by the scanner blocker or CrowdSec: this instance's allow_cidrs (local) " +
			"and, in a fleet, the fleet allow list (fleet, on the controller) or the entries the controller shares (shared). " +
			"Loopback, trusted proxies and private addresses are never blocked anyway and are not listed. Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*listScannerAllowListOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		set, _ := d.Scanner.Settings()
		out := &listScannerAllowListOutput{}
		out.Body.Max = scanner.MaxAllowCIDRs
		out.Body.Entries = make([]scannerAllowEntryBody, 0, len(set.AllowCIDRs))
		for _, c := range set.AllowCIDRs {
			out.Body.Entries = append(out.Body.Entries, scannerAllowEntryBody{CIDR: c, Source: "local"})
		}
		if d.AllowSources != nil {
			fleetList, shared, controller := d.AllowSources(ctx)
			for _, c := range fleetList {
				out.Body.Entries = append(out.Body.Entries, scannerAllowEntryBody{CIDR: c, Source: "fleet"})
			}
			for _, c := range shared {
				out.Body.Entries = append(out.Body.Entries, scannerAllowEntryBody{CIDR: c, Source: "shared", SharedBy: controller})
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
			"and only when CrowdSec deleted decisions or failed). Needs settings:write on all resources.",
	}, OpMeta{Scope: settings}, func(ctx context.Context, in *addScannerAllowEntryInput) (*addScannerAllowEntryOutput, error) {
		if err := requireGlobal(ctx, settings); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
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
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "remove-scanner-allow-entry", Method: http.MethodDelete, Path: "/api/v1/scanner/allow-list",
		Summary: "Remove an entry from the scanner allow list", Tags: []string{tag},
		Description: "Removes an address or CIDR from this instance's allow list; the address can be blocked again from its next scored request " +
			"(released blocks are not restored). 404 not_found when the entry is not in the list; an entry shared by the fleet controller " +
			"gives 409 fleet_managed. fleet=true removes it from the fleet allow list (fleet controller only, else 409 fleet_wrong_role). " +
			"Recorded in the audit log as scanner.allow_removed. Needs settings:write on all resources.",
	}, OpMeta{Scope: settings}, func(ctx context.Context, in *removeScannerAllowEntryInput) (*removeScannerAllowEntryOutput, error) {
		if err := requireGlobal(ctx, settings); err != nil {
			return nil, err
		}
		target, err := scanner.AllowEntry(in.CIDR)
		if err != nil {
			return nil, allowListError(ctx, d, err)
		}
		p, _ := authz.FromContext(ctx)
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
