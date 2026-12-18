package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/builds"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/osv"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/security"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// osvVulnURL is the public page of an OSV record.
const osvVulnURL = "https://osv.dev/vulnerability/"

// ---- access (Ruling 15, preflight R9, R16) ----

func securityActor(ctx context.Context, ip string) security.Actor {
	p, _ := authz.FromContext(ctx)
	return security.Actor{Principal: p, IP: ip}
}

// securityAllow returns the filter of the targets p has level a on (sites:* on a site, apps:* on an app).
func securityAllow(p authz.Principal, a targetAccess) func(kind, id string) bool {
	return func(kind, id string) bool {
		scope, rk := targetScope(builds.TargetKind(kind), a)
		return p.Can(scope, rk, id)
	}
}

// validTargetRef reports whether ref is an ID or a valid name (names go to GetByName: no NUL, no invalid UTF-8).
func validTargetRef(ref string) bool {
	if _, err := uuid.Parse(ref); err == nil {
		return true
	}
	return sites.ValidateName(ref) == nil
}

// parseSecurityTarget splits "site:<ref>" or "app:<ref>"; field names the input in the 422 detail.
func parseSecurityTarget(field, v string) (kind, ref string, err error) {
	kind, ref, _ = strings.Cut(v, ":")
	if (kind != lockfile.KindSite && kind != lockfile.KindApp) || !validTargetRef(ref) {
		return "", "", invalidAnalyticsInput(field, "must be site:<id or name> or app:<id or name>")
	}
	return kind, ref, nil
}

// securityTarget resolves a target and checks scope level a on it: 404 site_not_found/app_not_found when the caller
// cannot see it, 403 missing_scope when it can.
func securityTarget(ctx context.Context, d Deps, kind, ref string, a targetAccess) (id, name string, err error) {
	scope, _ := targetScope(builds.TargetKind(kind), a)
	if kind == lockfile.KindApp {
		if !validTargetRef(ref) {
			return "", "", appNotFound()
		}
		app, err := appFor(ctx, d, ref, scope)
		return app.ID, app.Name, err
	}
	if !validTargetRef(ref) || d.Sites == nil {
		return "", "", siteNotFound()
	}
	site, err := siteFor(ctx, d, ref, scope)
	return site.ID, site.Name, err
}

// ---- errors ----

func findingNotFound() error {
	return Err(http.StatusNotFound, "finding_not_found", "There is no finding with this ID.",
		"Check the ID; resolved findings are kept 90 days.")
}

// noSecurity answers when the API runs without the security service (only the OpenAPI export and tests do).
func noSecurity() error {
	return Err(http.StatusServiceUnavailable, "internal_error", "Security scanning is not set up on this instance.",
		"Restart npme; if it persists, check the server logs.")
}

// securityError maps an error of the security service to an API problem. Unknown errors are logged and become a 500.
func securityError(ctx context.Context, d Deps, err error) error {
	var verr *hosts.ValidationError
	switch {
	case errors.Is(err, security.ErrFindingNotFound):
		return findingNotFound()
	case errors.Is(err, security.ErrDisabled):
		return Err(http.StatusConflict, "security_scan_disabled", "Security scanning is turned off.",
			"Turn scanning on in Settings → Security scanning (NPME_SECURITY_SCAN=off wins).")
	case errors.Is(err, security.ErrRateLimited):
		return huma.ErrorWithHeaders(
			Err(http.StatusTooManyRequests, "rate_limited", "Too many scan requests within a minute (at most 5 per token or user, 10 in total).",
				"Wait a minute and try again."),
			http.Header{"Retry-After": {"60"}})
	case errors.As(err, &verr):
		return invalidAnalyticsInput(verr.Field, verr.Reason)
	}
	if ctx.Err() == nil {
		d.Log.Error("security service", "error", err)
	}
	return internalError()
}

// ---- bodies ----

type securityCountsBody struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown" doc:"No severity known (counts like medium for events)"`
}

func countsResponse(m map[string]int) securityCountsBody {
	return securityCountsBody{Critical: m["critical"], High: m["high"], Medium: m["medium"], Low: m["low"], Unknown: m["unknown"]}
}

type securityLockfileBody struct {
	Path     string `json:"path" example:".npme/package-lock.json" doc:"Relative to the version folder (or the repository for git builds)"`
	Kind     string `json:"kind" doc:"npm, pnpm, yarn, yarn-berry, bun or composer"`
	Packages int    `json:"packages" doc:"Registry packages read from it"`
	Error    string `json:"error" doc:"Why it could not be read; empty when it was read"`
	Note     string `json:"note" doc:"A hint, for example that the site serves the lockfile publicly"`
}

func lockfilesResponse(list []lockfile.Info) []securityLockfileBody {
	out := make([]securityLockfileBody, 0, len(list))
	for _, l := range list {
		out = append(out, securityLockfileBody{Path: l.Path, Kind: l.Kind, Packages: l.Packages, Error: l.Error, Note: l.Note})
	}
	return out
}

type securityTargetBody struct {
	Kind          string                 `json:"kind" doc:"site or app"`
	ID            string                 `json:"id" doc:"ID of the site or app (also for a preview)"`
	Name          string                 `json:"name"`
	Preview       string                 `json:"preview" doc:"Slug of the preview; empty for the site or app itself. Previews send no event and are not counted in the totals."`
	VersionID     string                 `json:"version_id" doc:"The live version (of a preview: the version it shows); empty when nothing is deployed"`
	VersionLabel  string                 `json:"version_label" example:"#3 first release"`
	Status        string                 `json:"status" doc:"pending, ok, no_version, no_lockfile, failed or disabled"`
	Note          string                 `json:"note"`
	Packages      int                    `json:"packages" doc:"Packages of the live version"`
	Lockfiles     []securityLockfileBody `json:"lockfiles" doc:"Lockfiles of the live version"`
	Counts        securityCountsBody     `json:"counts" doc:"Open findings by severity"`
	LastScanAt    time.Time              `json:"last_scan_at,omitzero"`
	LastSuccessAt time.Time              `json:"last_success_at,omitzero"`
	NextScanAt    time.Time              `json:"next_scan_at,omitzero"`
	LastError     string                 `json:"last_error" doc:"Error class of the last failed scan: timeout, connection failed, TLS error, redirect not followed, HTTP <status>, invalid response, version files unreadable, stored inventory unreadable or storing the results failed"`
}

type securityTargetRefBody struct {
	Kind string `json:"kind" doc:"site or app"`
	ID   string `json:"id"`
	Name string `json:"name" doc:"Empty when the target no longer exists"`
}

type securityFindingBody struct {
	ID              string                `json:"id"`
	Target          securityTargetRefBody `json:"target"`
	Preview         string                `json:"preview" doc:"Slug of the preview whose version has the finding; empty for the site or app itself"`
	Ecosystem       string                `json:"ecosystem" doc:"npm or Packagist"`
	Package         string                `json:"package"`
	Versions        []string              `json:"versions" doc:"Installed versions that are affected"`
	VulnerabilityID string                `json:"vulnerability_id" example:"GHSA-35jh-r3h4-6jhm"`
	Aliases         []string              `json:"aliases" example:"[\"CVE-2021-23337\"]"`
	Summary         string                `json:"summary"`
	Severity        string                `json:"severity" doc:"critical, high, medium, low or unknown"`
	Score           float64               `json:"score" doc:"CVSS 3 base score; 0 when none"`
	FixedVersion    string                `json:"fixed_version" doc:"Smallest version that fixes it for the highest installed version; empty when no fix is known"`
	Malicious       bool                  `json:"malicious" doc:"A malicious package (MAL- record)"`
	Dev             bool                  `json:"dev" doc:"Only a development dependency"`
	Usage           string                `json:"usage" enum:"imported,not_imported,unknown" doc:"Import check, a hint and not proof: imported = the project's own source files import or require the package; not_imported = no own source file does (only pulled in by other packages, or unused); unknown = no sources were checked (uploaded built sites, versions scanned before v1.1) or a limit was hit"`
	Lockfiles       []string              `json:"lockfiles" doc:"Lockfiles that list the package"`
	PublishedAt     time.Time             `json:"published_at,omitzero"`
	FirstSeenAt     time.Time             `json:"first_seen_at"`
	LastSeenAt      time.Time             `json:"last_seen_at"`
	ResolvedAt      time.Time             `json:"resolved_at,omitzero" doc:"Absent while the finding is open"`
}

func findingResponse(r *buildResolver, f security.Finding) securityFindingBody {
	return securityFindingBody{
		ID: f.ID, Target: securityTargetRefBody{Kind: f.TargetKind, ID: f.TargetID, Name: r.name(builds.TargetKind(f.TargetKind), f.TargetID)},
		Preview:   f.Preview,
		Ecosystem: f.Ecosystem, Package: f.Package, Versions: orEmpty(f.Versions), VulnerabilityID: f.VulnID,
		Aliases: orEmpty(f.Aliases), Summary: f.Summary, Severity: f.Severity, Score: f.Score, FixedVersion: f.FixedVersion,
		Malicious: f.Malicious, Dev: f.Dev, Usage: usageResponse(f.Usage), Lockfiles: orEmpty(f.Lockfiles), PublishedAt: f.PublishedAt,
		FirstSeenAt: f.FirstSeenAt, LastSeenAt: f.LastSeenAt, ResolvedAt: f.ResolvedAt,
	}
}

// usageResponse maps an unset usage to unknown.
func usageResponse(u string) string {
	if u == "" {
		return lockfile.UsageUnknown
	}
	return u
}

type osvEventBody struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

type osvRangeBody struct {
	Type   string         `json:"type" doc:"SEMVER or ECOSYSTEM"`
	Events []osvEventBody `json:"events"`
}

type osvReferenceBody struct {
	Type string `json:"type"`
	URL  string `json:"url" doc:"From OSV.dev: not checked by npme"`
}

type securityVulnBody struct {
	ID             string             `json:"id"`
	Summary        string             `json:"summary"`
	Details        string             `json:"details" doc:"Plain text (Markdown from OSV.dev), at most 20 000 characters"`
	Aliases        []string           `json:"aliases"`
	Published      time.Time          `json:"published,omitzero"`
	Modified       time.Time          `json:"modified,omitzero"`
	References     []osvReferenceBody `json:"references"`
	AffectedRanges []osvRangeBody     `json:"affected_ranges" doc:"Ranges of the finding's package"`
}

// vulnResponse is the cached record with the ranges of the finding's package (name case-insensitive for Packagist).
func vulnResponse(v osv.Vuln, f security.Finding) securityVulnBody {
	b := securityVulnBody{ID: v.ID, Summary: v.Summary, Details: v.Details, Aliases: orEmpty(v.Aliases), Published: v.Published,
		Modified: v.Modified, References: []osvReferenceBody{}, AffectedRanges: []osvRangeBody{}}
	for _, r := range v.References {
		b.References = append(b.References, osvReferenceBody{Type: r.Type, URL: r.URL})
	}
	for _, a := range v.Affected {
		if a.Package.Ecosystem != f.Ecosystem ||
			(a.Package.Name != f.Package && (f.Ecosystem != string(lockfile.Packagist) || !strings.EqualFold(a.Package.Name, f.Package))) {
			continue
		}
		for _, r := range a.Ranges {
			rb := osvRangeBody{Type: r.Type, Events: make([]osvEventBody, 0, len(r.Events))}
			for _, e := range r.Events {
				rb.Events = append(rb.Events, osvEventBody{Introduced: e.Introduced, Fixed: e.Fixed, LastAffected: e.LastAffected})
			}
			b.AffectedRanges = append(b.AffectedRanges, rb)
		}
	}
	return b
}

type securityPackageBody struct {
	Ecosystem string   `json:"ecosystem" doc:"npm or Packagist"`
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Dev       bool     `json:"dev" doc:"Only a development dependency"`
	Lockfiles []string `json:"lockfiles" doc:"Lockfiles that list it"`
}

// SecuritySettingsBody are the security scanning settings.
type SecuritySettingsBody struct {
	Enabled          bool     `json:"enabled" doc:"Check the packages of the live versions against OSV.dev (NPME_SECURITY_SCAN=off wins)"`
	EventMinSeverity string   `json:"event_min_severity" enum:"low,medium,high,critical" doc:"Lowest severity of a new finding that creates a security.vulnerabilities_found event (unknown counts as medium)"`
	EventDev         bool     `json:"event_dev" doc:"Findings in development-only packages create events too"`
	ExcludePackages  []string `json:"exclude_packages" maxItems:"50" example:"[\"@octo-org/*\"]" doc:"Package name patterns (path.Match, 1–200 characters each, at most 50) that are never sent to OSV.dev and never reported"`
}

// SecuritySettingsOutputBody are the settings with the environment switch and the read state.
type SecuritySettingsOutputBody struct {
	SecuritySettingsBody
	ForcedOff     bool `json:"forced_off" doc:"NPME_SECURITY_SCAN=off: nothing is sent to OSV.dev, whatever enabled says"`
	StoredInvalid bool `json:"stored_invalid" doc:"The stored settings could not be read: scanning is off until valid settings are saved"`
}

func securitySettingsResponse(d Deps, s security.Settings, invalid bool) SecuritySettingsOutputBody {
	return SecuritySettingsOutputBody{
		SecuritySettingsBody: SecuritySettingsBody{Enabled: s.Enabled, EventMinSeverity: s.EventMinSeverity, EventDev: s.EventDev,
			ExcludePackages: orEmpty(s.ExcludePackages)},
		ForcedOff: d.Security.ForcedOff(), StoredInvalid: invalid,
	}
}

// ---- inputs and outputs ----

type getSecurityOverviewOutput struct {
	Body struct {
		Enabled       bool                 `json:"enabled" doc:"Scanning runs (setting on and not turned off by NPME_SECURITY_SCAN)"`
		ForcedOff     bool                 `json:"forced_off" doc:"Turned off by NPME_SECURITY_SCAN=off"`
		StoredInvalid bool                 `json:"stored_invalid" doc:"The stored settings could not be read: scanning is off until valid settings are saved"`
		Stale         bool                 `json:"stale" doc:"The last successful scan of a listed target is older than 3 days"`
		LastSuccessAt time.Time            `json:"last_success_at,omitzero" doc:"Newest successful scan of the listed targets"`
		Counts        securityCountsBody   `json:"counts" doc:"Open findings of the listed targets by severity"`
		Targets       []securityTargetBody `json:"targets" doc:"Sites first, then apps, by name"`
	}
}

type listSecurityFindingsInput struct {
	Target      string `query:"target" maxLength:"200" example:"site:shop" doc:"Only findings of this target: site:<id or name> or app:<id or name>"`
	MinSeverity string `query:"min_severity" enum:"low,medium,high,critical" doc:"Lowest severity (unknown counts as medium)"`
	Status      string `query:"status" enum:"open,resolved,all" default:"open" doc:"open (default), resolved (kept 90 days) or all"`
	IncludeDev  bool   `query:"include_dev" default:"true" doc:"Include findings in development-only packages (default true)"`
	Previews    bool   `query:"previews" doc:"Include findings of previews (default false: only the sites and apps themselves)"`
	Package     string `query:"package" maxLength:"214" doc:"Only packages whose name contains this text (case-insensitive)"`
	Usage       string `query:"usage" enum:"imported,not_imported,unknown" doc:"Only findings with this import check result (a hint, not proof)"`
	Limit       int    `query:"limit" minimum:"1" maximum:"1000" default:"500" doc:"Maximum number of findings"`
}

type listSecurityFindingsOutput struct {
	Body struct {
		Findings  []securityFindingBody `json:"findings" doc:"Worst first: severity, score, package"`
		Truncated bool                  `json:"truncated" doc:"More findings matched than limit: filter by target, severity or package"`
	}
}

type securityFindingIDInput struct {
	ID string `path:"id" maxLength:"64" doc:"Finding ID"`
}

type getSecurityFindingOutput struct {
	Body struct {
		Finding       securityFindingBody      `json:"finding"`
		Vulnerability orNull[securityVulnBody] `json:"vulnerability" doc:"The OSV.dev record; null when it is not cached"`
		OSVURL        string                   `json:"osv_url" example:"https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm"`
	}
}

type listSecurityPackagesInput struct {
	Kind    string `path:"kind" enum:"site,app"`
	ID      string `path:"id" maxLength:"64" doc:"ID or name of the site or app"`
	Preview string `query:"preview" maxLength:"64" doc:"Slug of a preview: its packages instead of those of the live version"`
	Q       string `query:"q" maxLength:"214" doc:"Only packages whose name contains this text (case-insensitive)"`
	Limit   int    `query:"limit" minimum:"1" maximum:"5000" default:"1000" doc:"Maximum number of packages"`
}

type listSecurityPackagesOutput struct {
	Body struct {
		VersionID string                 `json:"version_id" doc:"The live version; empty when nothing is deployed"`
		Origin    string                 `json:"origin" doc:"files (read from the version) or build (read from the repository by a git build); empty when no inventory is recorded"`
		Lockfiles []securityLockfileBody `json:"lockfiles"`
		Packages  []securityPackageBody  `json:"packages" doc:"Sorted by ecosystem, name and version"`
		Truncated bool                   `json:"truncated" doc:"More packages matched than limit"`
	}
}

type scanSecurityInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Check the request without starting a scan"`
	Body   *struct {
		Targets []string `json:"targets,omitempty" maxItems:"100" maxLength:"80" example:"[\"site:shop\"]" doc:"site:<id or name> or app:<id or name>; empty = every site and app the caller may deploy"`
	}
}

type scanSecurityOutput struct {
	Status int
	Body   struct {
		Targets []securityTargetRefBody `json:"targets" doc:"The targets that are scanned"`
		DryRun  bool                    `json:"dry_run"`
	}
}

type getSecuritySettingsOutput struct{ Body SecuritySettingsOutputBody }

type updateSecuritySettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   SecuritySettingsBody
}

type updateSecuritySettingsOutput struct {
	Body struct {
		SecuritySettingsOutputBody
		DryRun bool `json:"dry_run" doc:"true when the settings were only validated and not saved"`
	}
}

// ---- operations ----

func registerSecurity(h huma.API, d Deps) {
	const tag = "security"

	Register(h, huma.Operation{
		OperationID: "get-security-overview", Method: http.MethodGet, Path: "/api/v1/security",
		Summary: "Get the security scan overview", Tags: []string{tag},
		Description: "The sites and apps the caller has sites:read or apps:read on, with the scan state, the lockfiles and the open " +
			"findings by severity of their live version, and the totals of these targets. npme checks the packages of the live " +
			"versions against OSV.dev once a day, 10 s after a deploy and on scan-security. Previews that show a version are listed " +
			"after their site or app (field preview) and are not counted in the totals.",
	}, OpMeta{}, func(ctx context.Context, _ *struct{}) (*getSecurityOverviewOutput, error) {
		if d.Security == nil {
			return nil, noSecurity()
		}
		p, _ := authz.FromContext(ctx)
		ov, err := d.Security.Overview(ctx, securityAllow(p, accessRead))
		if err != nil {
			return nil, securityError(ctx, d, err)
		}
		out := &getSecurityOverviewOutput{}
		b := &out.Body
		b.Enabled, b.ForcedOff, b.StoredInvalid, b.Stale, b.LastSuccessAt = ov.Enabled, ov.ForcedOff, ov.StoredInvalid, ov.Stale, ov.LastSuccessAt
		b.Counts = countsResponse(ov.Counts)
		b.Targets = make([]securityTargetBody, 0, len(ov.Targets))
		for _, t := range ov.Targets {
			b.Targets = append(b.Targets, securityTargetBody{
				Kind: t.Kind, ID: t.ID, Name: t.Name, Preview: t.Preview, VersionID: t.VersionID, VersionLabel: t.VersionLabel, Status: string(t.State.Status),
				Note: t.State.Note, Packages: t.State.Packages, Lockfiles: lockfilesResponse(t.Lockfiles), Counts: countsResponse(t.Counts),
				LastScanAt: t.State.LastScanAt, LastSuccessAt: t.State.LastSuccessAt, NextScanAt: t.State.NextScanAt, LastError: t.State.LastError,
			})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-security-findings", Method: http.MethodGet, Path: "/api/v1/security/findings",
		Summary: "List vulnerability findings", Tags: []string{tag},
		Description: "Known vulnerabilities in the packages of the live versions, worst first; with previews=true also those of the " +
			"previews (field preview). Lists the findings of the sites and apps the caller has sites:read or apps:read on; a target " +
			"filter the caller cannot see is 404 site_not_found or app_not_found.",
	}, OpMeta{}, func(ctx context.Context, in *listSecurityFindingsInput) (*listSecurityFindingsOutput, error) {
		if d.Security == nil {
			return nil, noSecurity()
		}
		if err := checkText("target", in.Target, "package", in.Package); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		f := security.FindingFilter{MinSeverity: in.MinSeverity, Status: in.Status, Package: in.Package, IncludeDev: in.IncludeDev,
			Previews: in.Previews, Usage: in.Usage, Limit: in.Limit, Allow: securityAllow(p, accessRead)}
		if in.Target != "" {
			kind, ref, err := parseSecurityTarget("target", in.Target)
			if err != nil {
				return nil, err
			}
			id, _, err := securityTarget(ctx, d, kind, ref, accessRead)
			if err != nil {
				return nil, err
			}
			f.Kind, f.TargetID = kind, id
		}
		list, more, err := d.Security.Findings(ctx, f)
		if err != nil {
			return nil, securityError(ctx, d, err)
		}
		r := newBuildResolver(ctx, d)
		out := &listSecurityFindingsOutput{}
		out.Body.Findings, out.Body.Truncated = make([]securityFindingBody, 0, len(list)), more
		for _, x := range list {
			out.Body.Findings = append(out.Body.Findings, findingResponse(r, x))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-security-finding", Method: http.MethodGet, Path: "/api/v1/security/findings/{id}",
		Summary: "Get a vulnerability finding", Tags: []string{tag},
		Description: "The finding with its OSV.dev record (summary, details, aliases, references and the affected ranges of the " +
			"package). Needs sites:read or apps:read on its target; otherwise 404 finding_not_found.",
	}, OpMeta{}, func(ctx context.Context, in *securityFindingIDInput) (*getSecurityFindingOutput, error) {
		if d.Security == nil {
			return nil, noSecurity()
		}
		if _, err := uuid.Parse(in.ID); err != nil {
			return nil, findingNotFound()
		}
		f, v, err := d.Security.Finding(ctx, in.ID)
		if err != nil {
			return nil, securityError(ctx, d, err)
		}
		p, _ := authz.FromContext(ctx)
		if !securityAllow(p, accessRead)(f.TargetKind, f.TargetID) {
			return nil, findingNotFound()
		}
		out := &getSecurityFindingOutput{}
		out.Body.Finding = findingResponse(newBuildResolver(ctx, d), f)
		out.Body.OSVURL = osvVulnURL + url.PathEscape(f.VulnID)
		if v != nil {
			vb := vulnResponse(*v, f)
			out.Body.Vulnerability = orNull[securityVulnBody]{&vb}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-security-packages", Method: http.MethodGet, Path: "/api/v1/security/targets/{kind}/{id}/packages",
		Summary: "List the packages of a site or app", Tags: []string{tag},
		Description: "The lockfiles and registry packages npme read for the live version (only these are checked). Needs sites:read " +
			"on the site or apps:read on the app.",
	}, OpMeta{}, func(ctx context.Context, in *listSecurityPackagesInput) (*listSecurityPackagesOutput, error) {
		if d.Security == nil {
			return nil, noSecurity()
		}
		if err := checkText("q", in.Q, "preview", in.Preview); err != nil {
			return nil, err
		}
		id, _, err := securityTarget(ctx, d, in.Kind, in.ID, accessRead)
		if err != nil {
			return nil, err
		}
		inv, more, err := d.Security.Packages(ctx, in.Kind, id, in.Preview, in.Q, in.Limit)
		if err != nil {
			return nil, securityError(ctx, d, err)
		}
		out := &listSecurityPackagesOutput{}
		b := &out.Body
		b.VersionID, b.Origin, b.Lockfiles, b.Truncated = inv.VersionID, inv.Origin, lockfilesResponse(inv.Lockfiles), more
		b.Packages = make([]securityPackageBody, 0, len(inv.Packages))
		for _, pk := range inv.Packages {
			paths := make([]string, 0, len(pk.Lockfiles))
			for _, i := range pk.Lockfiles {
				if i >= 0 && i < len(inv.Lockfiles) {
					paths = append(paths, inv.Lockfiles[i].Path)
				}
			}
			b.Packages = append(b.Packages, securityPackageBody{Ecosystem: string(pk.Ecosystem), Name: pk.Name, Version: pk.Version, Dev: pk.Dev, Lockfiles: paths})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "scan-security", Method: http.MethodPost, Path: "/api/v1/security/scan",
		Summary: "Scan sites and apps now", Tags: []string{tag}, DefaultStatus: http.StatusAccepted,
		Description: "Makes the targets due and starts a scan in the background (at most 5 requests per minute per token or user and 10 per " +
				"minute in total: 429 rate_limited with Retry-After). " +
			"Sends the ecosystem, name and version of each package to OSV.dev. Needs sites:deploy or apps:deploy on each target; without " +
			"targets every site and app the caller may deploy is scanned. 409 security_scan_disabled while scanning is off. " +
			"get-security-overview shows the result.",
	}, OpMeta{}, func(ctx context.Context, in *scanSecurityInput) (*scanSecurityOutput, error) {
		if d.Security == nil {
			return nil, noSecurity()
		}
		p, _ := authz.FromContext(ctx)
		var refs []security.TargetRef
		var body []securityTargetRefBody
		var targets []string
		if in.Body != nil {
			targets = in.Body.Targets
		}
		if len(targets) > 0 {
			seen := map[string]bool{}
			for _, v := range targets {
				kind, ref, err := parseSecurityTarget("targets", v)
				if err != nil {
					return nil, err
				}
				id, name, err := securityTarget(ctx, d, kind, ref, accessDeploy)
				if err != nil {
					return nil, err
				}
				if seen[kind+":"+id] {
					continue
				}
				seen[kind+":"+id] = true
				refs = append(refs, security.TargetRef{Kind: kind, ID: id})
				body = append(body, securityTargetRefBody{Kind: kind, ID: id, Name: name})
			}
		} else {
			ov, err := d.Security.Overview(ctx, securityAllow(p, accessDeploy))
			if err != nil {
				return nil, securityError(ctx, d, err)
			}
			all := p.Can(authz.ScopeSitesDeploy, authz.KindSite, "*") && p.Can(authz.ScopeAppsDeploy, authz.KindApp, "*")
			if len(ov.Targets) == 0 && !all {
				return nil, missingScope(authz.ScopeSitesDeploy)
			}
			for _, t := range ov.Targets {
				if t.Preview != "" {
					continue // scanned with its site or app
				}
				if !all {
					refs = append(refs, security.TargetRef{Kind: t.Kind, ID: t.ID})
				}
				body = append(body, securityTargetRefBody{Kind: t.Kind, ID: t.ID, Name: t.Name})
			}
		}
		if err := d.Security.ScanNow(ctx, securityActor(ctx, in.ip), refs, in.DryRun); err != nil {
			return nil, securityError(ctx, d, err)
		}
		out := &scanSecurityOutput{Status: http.StatusAccepted}
		out.Body.Targets, out.Body.DryRun = body, in.DryRun
		if out.Body.Targets == nil {
			out.Body.Targets = []securityTargetRefBody{}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-security-settings", Method: http.MethodGet, Path: "/api/v1/settings/security",
		Summary: "Get the security scanning settings", Tags: []string{tag},
		Description: "Whether scanning runs, which new findings create events and the packages that are never checked. Needs sites:read " +
			"on all sites or apps:read on all apps.",
	}, OpMeta{}, func(ctx context.Context, _ *struct{}) (*getSecuritySettingsOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeSitesRead, authz.KindSite, "*") && !p.Can(authz.ScopeAppsRead, authz.KindApp, "*") {
			return nil, missingScope(authz.ScopeSitesRead)
		}
		if d.Security == nil {
			return nil, noSecurity()
		}
		s, invalid, err := d.Security.Settings(ctx)
		if err != nil {
			return nil, securityError(ctx, d, err)
		}
		return &getSecuritySettingsOutput{Body: securitySettingsResponse(d, s, invalid)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-security-settings", Method: http.MethodPut, Path: "/api/v1/settings/security",
		Summary: "Change the security scanning settings", Tags: []string{tag},
		Description: "Replaces all settings and returns the saved settings; with dry_run=true it only validates them. A change of " +
			"exclude_packages or turning scanning on scans every target again. Recorded in the audit log as settings.security_updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateSecuritySettingsInput) (*updateSecuritySettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.Security == nil {
			return nil, noSecurity()
		}
		saved, err := d.Security.UpdateSettings(ctx, securityActor(ctx, in.ip), security.Settings{Enabled: in.Body.Enabled,
			EventMinSeverity: in.Body.EventMinSeverity, EventDev: in.Body.EventDev, ExcludePackages: in.Body.ExcludePackages}, in.DryRun)
		if err != nil {
			return nil, securityError(ctx, d, err)
		}
		out := &updateSecuritySettingsOutput{}
		out.Body.SecuritySettingsOutputBody, out.Body.DryRun = securitySettingsResponse(d, saved, false), in.DryRun
		return out, nil
	})
}
