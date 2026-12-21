package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/configdoc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

// maxConfigImportBody is huma's body limit of import-config: JSON escaping makes a 4 MiB document larger than 4 MiB.
const maxConfigImportBody = 5 << 20

// configImportReadTimeout replaces huma's 5 s body read timeout: 4 MiB over a slow uplink takes longer.
const configImportReadTimeout = 2 * time.Minute

// maxBlockedNames is the number of blocked items the config_import_blocked detail names.
const maxBlockedNames = 5

type configCountsBody struct {
	Networks             int `json:"networks"`
	ProxyProfiles        int `json:"proxy_profiles"`
	AccessLists          int `json:"access_lists"`
	DNSCredentials       int `json:"dns_credentials"`
	Certificates         int `json:"certificates"`
	Hosts                int `json:"hosts"`
	Sites                int `json:"sites"`
	Apps                 int `json:"apps"`
	GitSources           int `json:"git_sources"`
	NotificationChannels int `json:"notification_channels"`
	NotificationRules    int `json:"notification_rules"`
	UptimeMonitors       int `json:"uptime_monitors"`
	StatusPages          int `json:"status_pages"`
	Segments             int `json:"segments" doc:"Saved analytics filters"`
	Settings             int `json:"settings"`
}

type exportConfigInput struct {
	clientInfo
	r       *http.Request
	HostID  string `query:"host_id" maxLength:"64" doc:"Export only this host and the objects it uses"`
	Secrets bool   `query:"secrets" doc:"Include DNS credential values, certificate PEM and private keys, password hashes and snippets in plain text (needs config:export-secrets). Secrets of sites, apps, git sources, notification channels and settings are never exported."`
}

// Resolve keeps the request: the export calls REST operations in process with its address.
func (in *exportConfigInput) Resolve(ctx huma.Context) []error {
	in.clientInfo.Resolve(ctx)
	in.r, _ = humago.Unwrap(ctx)
	return nil
}

type exportConfigOutput struct {
	Body struct {
		YAML    string           `json:"yaml" doc:"The YAML document (apiVersion npme/v2, kind Config)"`
		Counts  configCountsBody `json:"counts" doc:"Objects in the document"`
		Skipped []string         `json:"skipped" doc:"What the export left out, one line each (for example the admin host, or a section or setting the caller may not read)"`
	}
}

type importConfigInput struct {
	clientInfo
	w      http.ResponseWriter
	r      *http.Request
	DryRun bool `query:"dry_run" doc:"Plan the import and check it (nginx and every REST operation with dry_run) without saving anything"`
	Body   struct {
		YAML string `json:"yaml" doc:"The YAML document from export-config (apiVersion npme/v1 or npme/v2), at most 4 MiB"`
	}
}

// Resolve keeps the ResponseWriter for the write deadline and the request for the in-process REST calls.
func (in *importConfigInput) Resolve(ctx huma.Context) []error {
	in.clientInfo.Resolve(ctx)
	in.r, in.w = humago.Unwrap(ctx)
	return nil
}

type configMessageBody struct {
	Severity string `json:"severity" enum:"info,warning,blocking"`
	Code     string `json:"code"`
	Text     string `json:"text"`
}

type configItemBody struct {
	Kind       string              `json:"kind" enum:"network,proxy_profile,access_list,dns_credential,certificate,host,site,app,git_source,notification_channel,notification_rule,uptime_monitor,status_page,setting"`
	Name       string              `json:"name"`
	Status     string              `json:"status" enum:"new,update,unchanged,blocked"`
	ExistingID string              `json:"existing_id" doc:"The matched npme object; empty for a new one"`
	Messages   []configMessageBody `json:"messages"`
}

type configPlanCountsBody struct {
	New       int `json:"new"`
	Update    int `json:"update"`
	Unchanged int `json:"unchanged"`
	Blocked   int `json:"blocked"`
}

type importConfigOutput struct {
	Body struct {
		DryRun bool                 `json:"dry_run"`
		Items  []configItemBody     `json:"items" doc:"Every document object in import stage order: sites, apps, networks, proxy profiles, access lists, DNS credentials, certificates, hosts, git sources, uptime monitors, status pages, notification channels, notification rules, settings"`
		Counts configPlanCountsBody `json:"counts" doc:"Items by status"`
		Diff   string               `json:"diff" doc:"nginx config diff of the changes; empty when nothing changes"`
		// NginxOutput is set only by a dry run that nginx rejected: the plan stays visible with the reason
		NginxOutput string `json:"nginx_output,omitempty" doc:"Dry run only: nginx -t rejected the configuration of the import (excerpt of its output); a real run would answer 422 nginx_config_invalid"`
	}
}

// exportSource hides the secret methods of a Source: an export without secrets can never read a stored secret.
type exportSource struct{ configdoc.Source }

var errSecretsNotRequested = errors.New("config export: secrets were not requested")

func (exportSource) CertificateKeyPEM(context.Context, string) (string, error) {
	return "", errSecretsNotRequested
}
func (exportSource) DNSCredentialValues(context.Context, string) (map[string]string, error) {
	return nil, errSecretsNotRequested
}
func (exportSource) AccessListHashes(context.Context, string) (map[string]string, error) {
	return nil, errSecretsNotRequested
}

func configCounts(doc configdoc.Doc) configCountsBody {
	c := configCountsBody{Networks: len(doc.Networks), ProxyProfiles: len(doc.ProxyProfiles), AccessLists: len(doc.AccessLists),
		DNSCredentials: len(doc.DNSCredentials), Certificates: len(doc.Certificates), Hosts: len(doc.Hosts),
		Sites: len(doc.Sites), Apps: len(doc.Apps), GitSources: len(doc.GitSources), Segments: len(doc.Segments),
		Settings: len(doc.Settings)}
	if n := doc.Notifications; n != nil {
		c.NotificationChannels, c.NotificationRules = len(n.Channels), len(n.Rules)
	}
	if u := doc.Uptime; u != nil {
		c.UptimeMonitors, c.StatusPages = len(u.Monitors), len(u.StatusPages)
	}
	return c
}

// configReadSkips are the v2 sections the caller may not read (read scope on all resources): section key → reason.
// Settings are checked per setting by its GET.
func configReadSkips(ctx context.Context) map[string]string {
	p, _ := authz.FromContext(ctx)
	skip := map[string]string{}
	need := func(key string, scopes ...authz.Scope) {
		for _, s := range scopes {
			if !p.Can(s, authz.KindAll, "*") {
				skip[key] = fmt.Sprintf("not exported (needs %s on all resources)", s)
				return
			}
		}
	}
	need("sites", authz.ScopeSitesRead)
	need("apps", authz.ScopeAppsRead)
	need("git_sources", authz.ScopeSitesRead, authz.ScopeAppsRead)
	need("notifications", authz.ScopeNotificationsRead)
	need("uptime", authz.ScopeUptimeRead)
	need("segments", authz.ScopeAnalyticsRead)
	return skip
}

// configWriteScope checks the write scopes the sections of doc need on all resources (403 missing_scope).
func configWriteScope(ctx context.Context, doc configdoc.Doc) error {
	if doc.HasV1() {
		if err := importScope(ctx); err != nil {
			return err
		}
	}
	var need []authz.Scope
	if len(doc.Sites) > 0 {
		need = append(need, authz.ScopeSitesWrite)
	}
	if len(doc.Apps) > 0 {
		need = append(need, authz.ScopeAppsWrite)
	}
	for _, g := range doc.GitSources {
		if g.Target.Kind == "app" {
			need = append(need, authz.ScopeAppsWrite)
		} else {
			need = append(need, authz.ScopeSitesWrite)
		}
	}
	if n := doc.Notifications; n != nil && len(n.Channels)+len(n.Rules) > 0 {
		need = append(need, authz.ScopeNotificationsWrite)
	}
	if u := doc.Uptime; u != nil && len(u.Monitors)+len(u.StatusPages) > 0 {
		need = append(need, authz.ScopeUptimeWrite)
	}
	if len(doc.Settings)+len(doc.Segments) > 0 {
		need = append(need, authz.ScopeSettingsWrite)
	}
	for _, s := range need {
		if err := requireGlobal(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// configKindCounts counts the plan items by kind and status (audit entry config.imported).
func configKindCounts(p configdoc.Plan) map[string]map[string]int {
	out := map[string]map[string]int{}
	for _, it := range p.Items {
		if out[it.Kind] == nil {
			out[it.Kind] = map[string]int{}
		}
		out[it.Kind][it.Status]++
	}
	return out
}

// configPartial is the 409 config_import_partial problem of an import that failed after earlier stages were saved.
func configPartial(ctx context.Context, log *slog.Logger, pe *configdoc.PartialError) error {
	var detail string
	var re *configdoc.RESTError
	var item *configdoc.ItemFailure
	switch {
	case errors.As(pe.Err, &re):
		detail = re.Detail
	case errors.As(pe.Err, &item):
		detail = problemDetail(itemProblem(ctx, log, item.Err))
	default:
		detail = problemDetail(configImportError(ctx, log, pe.Err))
	}
	return Err(http.StatusConflict, "config_import_partial", pe.Detail(detail),
		"Fix the document and import it again; objects already imported show as unchanged.")
}

func problemDetail(err error) string {
	if p, ok := err.(*Problem); ok {
		return p.Detail
	}
	return "internal error"
}

func configImportResponse(res configdoc.Result) *importConfigOutput {
	out := &importConfigOutput{}
	b := &out.Body
	b.DryRun, b.Diff, b.Items = res.DryRun, res.Diff, make([]configItemBody, 0, len(res.Plan.Items))
	c := res.Plan.Counts
	b.Counts = configPlanCountsBody{New: c[configdoc.StatusNew], Update: c[configdoc.StatusUpdate],
		Unchanged: c[configdoc.StatusUnchanged], Blocked: c[configdoc.StatusBlocked]}
	for _, it := range res.Plan.Items {
		msgs := make([]configMessageBody, 0, len(it.Messages))
		for _, m := range it.Messages {
			msgs = append(msgs, configMessageBody(m))
		}
		b.Items = append(b.Items, configItemBody{Kind: it.Kind, Name: it.Name, Status: it.Status, ExistingID: it.ExistingID, Messages: msgs})
	}
	return out
}

// configBlocked is the 422 config_import_blocked problem; the detail names up to maxBlockedNames blocked items.
func configBlocked(p configdoc.Plan) error {
	var named []string
	for _, it := range p.Items {
		if it.Status != configdoc.StatusBlocked {
			continue
		}
		if len(named) == maxBlockedNames {
			break
		}
		var codes []string
		for _, m := range it.Messages {
			if m.Severity == configdoc.SeverityBlocking {
				codes = append(codes, m.Code)
			}
		}
		named = append(named, fmt.Sprintf("%s %q (%s)", configdoc.Label(it.Kind), it.Name, strings.Join(codes, ", ")))
	}
	n := p.Counts[configdoc.StatusBlocked]
	detail := fmt.Sprintf("%d items of the document are blocked: %s", n, strings.Join(named, "; "))
	if n > len(named) {
		detail += fmt.Sprintf("; and %d more", n-len(named))
	}
	return Err(http.StatusUnprocessableEntity, "config_import_blocked", detail+". Nothing was imported.",
		"Run with dry_run=true to see every item.")
}

// configImportError maps an error of the config import. A *configdoc.ParseError never reaches here (its text can
// quote document values and is returned to the caller only); unknown errors are logged by proxyError without
// document values.
func configImportError(ctx context.Context, log *slog.Logger, err error) error {
	var item *configdoc.ItemFailure
	var testErr *nginx.TestError
	var re *configdoc.RESTError
	switch {
	case errors.As(err, &item):
		p := itemProblem(ctx, log, item.Err)
		if prob, ok := p.(*Problem); ok {
			prob.Detail = item.Label() + ": " + prob.Detail
		}
		return p
	case errors.As(err, &re):
		// a REST operation of a YAML v2 section failed before anything was saved: its problem as it is
		status := re.Status
		if status == 0 {
			status = http.StatusUnprocessableEntity
		}
		return Err(status, re.Code, re.Detail, "Nothing was saved. Fix the cause and import again; dry_run=true checks the document.")
	case errors.As(err, &testErr):
		return nginxConfigInvalid(ctx, excerpt(testErr.Output, maxImportExcerpt),
			"nginx rejected the configuration of the import; nothing was saved. Fix or leave out the host that the output names.")
	case errors.Is(err, certs.ErrIssuanceBusy):
		return certsError(ctx, log, err)
	}
	return proxyError(ctx, log, err, "not_found")
}

// registerConfig registers export-config and import-config; root is the API's own handler (set by New after the
// router is built), through which the YAML v2 sections run their REST operations in process.
func registerConfig(h huma.API, d Deps, root *rootHandler) {
	const tag = "config"
	var importing atomic.Bool // one import-config at a time

	Register(h, huma.Operation{
		OperationID: "export-config", Method: http.MethodGet, Path: "/api/v1/config/export",
		Summary: "Export the configuration as YAML", Tags: []string{tag},
		Description: "Returns one YAML document (apiVersion npme/v2): networks, proxy profiles, access lists, DNS credentials, " +
			"certificates and hosts, plus sites, apps, git sources, notifications (channels, rules), uptime (monitors, status pages) " +
			"and settings; references between objects use names. A section is included only when the caller has its read scope on " +
			"all resources (sites:read, apps:read, both for git sources, notifications:read, uptime:read); a setting the caller cannot " +
			"read is left out; every part left out is a line in skipped. Hosts of kind site and app name their site or app; the admin " +
			"host and the admin port access are never exported. Files and versions of sites and apps are not part of the document " +
			"(backups move them). With host_id only that host and the objects it uses, for a site or app host also its site or app " +
			"(404 host_not_found for an unknown ID). Without secrets the document holds no " +
			"secret value, password hash, private key, certificate PEM or snippet text; secrets=true includes them in plain text " +
			"and needs config:export-secrets. Secrets of sites, apps, git sources, notification channels and settings are never " +
			"exported. Recorded in the audit log as config.exported.",
	}, OpMeta{Scope: authz.ScopeConfigExport}, func(ctx context.Context, in *exportConfigInput) (*exportConfigOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeConfigExport); err != nil {
			return nil, err
		}
		wrap := func(src configdoc.Source) configdoc.Source { return exportSource{src} }
		if in.Secrets {
			if err := requireGlobal(ctx, authz.ScopeConfigExportSecrets); err != nil {
				return nil, err
			}
			wrap = nil
		}
		// the names of sites and apps (site and app hosts) are read first: the snapshot holds the only SQLite connection
		e := &configdoc.Exporter{REST: newInProcessREST(root.h, root.oapi, in.r), Secrets: in.Secrets, HostID: in.HostID}
		names, err := configdoc.LoadNames(ctx, e.REST)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		e.Names = names
		// one read-only transaction: a concurrent change cannot leave a reference without its object
		doc, err := configdoc.ExportSnapshot(ctx, d.Store, d.Certs, wrap,
			configdoc.ExportOptions{HostID: in.HostID, Secrets: in.Secrets, Now: d.Now(), Version: version.Version, Names: names})
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		if err := configdoc.ExportSections(ctx, e, &doc, configReadSkips(ctx)); err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		text, err := configdoc.Marshal(doc)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		p, _ := authz.FromContext(ctx)
		if err := d.Audit.Record(ctx, p, in.ip, "config.exported", "config", "",
			map[string]any{"host_id": in.HostID, "secrets": in.Secrets}); err != nil {
			d.Log.Error("writing audit entry failed", "action", "config.exported", "error", err)
		}
		out := &exportConfigOutput{}
		out.Body.YAML, out.Body.Counts, out.Body.Skipped = string(text), configCounts(doc), append([]string{}, doc.Skipped...)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "import-config", Method: http.MethodPost, Path: ConfigImportPath,
		Summary: "Import a YAML configuration", Tags: []string{tag}, MaxBodyBytes: maxConfigImportBody,
		BodyReadTimeout: configImportReadTimeout,
		Description: "Merges a document from export-config (apiVersion npme/v1 or npme/v2) into npme; nothing is ever deleted. Each object " +
			"is matched to an existing one by its natural key (networks, proxy profiles, access lists and DNS credentials by name; " +
			"certificates by name, else by source and domains; hosts by kind and domains, streams by port and protocol; sites, apps, " +
			"channels, rules, your own monitors and status pages by name; default checks of hosts by host and managed; settings by " +
			"key) and gets a status: new, update, unchanged or blocked " +
			"(the messages say why). Certificates are only created, never changed; a stored DNS credential changes only when the " +
			"document has its values. A host without security_headers keeps its stored preset. Access-list users without " +
			"password keep their stored password; snippets left out of an export without secrets stay as stored; a setting field the " +
			"document leaves out keeps its stored value, and so does a reference field (rule channels and hosts, monitor host, " +
			"status page host and monitors; an empty list clears it). A default check that npme has not created yet is left out " +
			"of a status page with the warning managed_monitor_later. Sites, apps, git sources, uptime, notifications and settings run through " +
			"their REST operations as the caller (each audited on its own); a pre-flight checks every operation with dry_run=true. " +
			"The import runs in stages: 1 sites and apps, 2 networks to hosts (one change with one nginx test and one reload), " +
			"3 git sources, 4 uptime monitors and status pages, 5 notifications, 6 settings. With dry_run=true nothing is saved and " +
			"the result shows the plan and the nginx config diff; without it, any blocked item answers 422 config_import_blocked and " +
			"nothing is saved. A failure in a later stage answers 409 config_import_partial: the detail names what was saved and what " +
			"failed; saved objects stay, and importing the fixed document again shows them as unchanged. The admin port access is " +
			"never imported. 422 config_invalid for a document that is not valid YAML of this format (the detail names the line). " +
			"One import runs at a time (409 import_busy). Needs settings:write, plus for the networks-to-hosts part hosts:write, hosts:snippets and certs:write, and per section " +
			"its write scope (sites:write, apps:write, notifications:write, uptime:write), all on all resources. Recorded in the " +
			"audit log per object and as config.imported.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *importConfigInput) (*importConfigOutput, error) {
		if len(in.Body.YAML) > configdoc.MaxBytes {
			return nil, Err(http.StatusRequestEntityTooLarge, "body_too_large", "The YAML document is larger than 4 MiB.",
				"Split the document, for example export and import one host at a time (export-config with host_id).")
		}
		doc, err := configdoc.Parse([]byte(in.Body.YAML))
		if err != nil {
			// the text can quote document values (also secrets): return it, never log or audit it
			return nil, Err(http.StatusUnprocessableEntity, "config_invalid", err.Error(),
				"Fix the document at the named line; export-config shows the expected format (apiVersion npme/v2, kind Config).")
		}
		if err := configWriteScope(ctx, doc); err != nil {
			return nil, err
		}
		if !importing.CompareAndSwap(false, true) {
			return nil, Err(http.StatusConflict, "import_busy", "Another config import is running.",
				"Wait for the running import to finish, then try again.")
		}
		defer importing.Store(false)
		extendWriteDeadline(d.Log, in.w, openDeadline)
		a := actorOf(ctx, in.ip)
		res, err := configdoc.ImportV2(ctx, d.Proxy, d.Certs, newInProcessREST(root.h, root.oapi, in.r), a, doc, in.DryRun)
		if errors.Is(err, configdoc.ErrBlocked) {
			return nil, configBlocked(res.Plan)
		}
		if pe := (*configdoc.PartialError)(nil); errors.As(err, &pe) {
			// what was written: the saved stages and the failed item (res.Plan is still the pre-flight plan)
			if aerr := d.Audit.Record(context.WithoutCancel(ctx), a.Principal, in.ip, "config.imported", "config", "",
				map[string]any{"partial": true, "saved": pe.Saved, "failed": map[string]any{"kind": pe.Kind, "name": pe.Name}}); aerr != nil {
				d.Log.Error("writing audit entry failed", "action", "config.imported", "error", aerr)
			}
			return nil, configPartial(ctx, d.Log, pe)
		}
		if testErr := (*nginx.TestError)(nil); in.DryRun && errors.As(err, &testErr) {
			// a dry run keeps the plan: the caller sees which items there are and why nginx rejects them
			out := configImportResponse(res)
			out.Body.NginxOutput = excerpt(testErr.Output, maxImportExcerpt)
			return out, nil
		}
		if err != nil && !errors.Is(err, proxy.ErrActivateFailed) {
			return nil, configImportError(ctx, d.Log, err)
		}
		c := res.Plan.Counts
		if !in.DryRun && c[configdoc.StatusNew]+c[configdoc.StatusUpdate] > 0 {
			if aerr := d.Audit.Record(context.WithoutCancel(ctx), a.Principal, in.ip, "config.imported", "config", "",
				map[string]any{"counts": configKindCounts(res.Plan)}); aerr != nil {
				d.Log.Error("writing audit entry failed", "action", "config.imported", "error", aerr)
			}
		}
		if err != nil {
			return nil, nginxReloadFailed()
		}
		return configImportResponse(res), nil
	})
}
