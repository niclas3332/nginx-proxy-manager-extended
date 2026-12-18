package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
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
	Networks       int `json:"networks"`
	ProxyProfiles  int `json:"proxy_profiles"`
	AccessLists    int `json:"access_lists"`
	DNSCredentials int `json:"dns_credentials"`
	Certificates   int `json:"certificates"`
	Hosts          int `json:"hosts"`
}

type exportConfigInput struct {
	clientInfo
	HostID  string `query:"host_id" maxLength:"64" doc:"Export only this host and the objects it uses"`
	Secrets bool   `query:"secrets" doc:"Include DNS credential values, certificate PEM and private keys, password hashes and snippets in plain text (needs config:export-secrets)"`
}

type exportConfigOutput struct {
	Body struct {
		YAML    string           `json:"yaml" doc:"The YAML document (apiVersion npme/v1, kind Config)"`
		Counts  configCountsBody `json:"counts" doc:"Objects in the document"`
		Skipped []string         `json:"skipped" doc:"What the export left out, one line each (for example hosts of kinds YAML v1 does not carry)"`
	}
}

type importConfigInput struct {
	clientInfo
	w      http.ResponseWriter
	DryRun bool `query:"dry_run" doc:"Plan the import and check it with nginx without saving anything"`
	Body   struct {
		YAML string `json:"yaml" doc:"The YAML document from export-config, at most 4 MiB"`
	}
}

// Resolve keeps the ResponseWriter for the write deadline.
func (in *importConfigInput) Resolve(ctx huma.Context) []error {
	in.clientInfo.Resolve(ctx)
	_, in.w = humago.Unwrap(ctx)
	return nil
}

type configMessageBody struct {
	Severity string `json:"severity" enum:"info,warning,blocking"`
	Code     string `json:"code"`
	Text     string `json:"text"`
}

type configItemBody struct {
	Kind       string              `json:"kind" enum:"network,proxy_profile,access_list,dns_credential,certificate,host"`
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
		Items  []configItemBody     `json:"items" doc:"Every document object in the order networks, proxy profiles, access lists, DNS credentials, certificates, hosts"`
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
	return configCountsBody{Networks: len(doc.Networks), ProxyProfiles: len(doc.ProxyProfiles), AccessLists: len(doc.AccessLists),
		DNSCredentials: len(doc.DNSCredentials), Certificates: len(doc.Certificates), Hosts: len(doc.Hosts)}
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
	switch {
	case errors.As(err, &item):
		p := itemProblem(ctx, log, item.Err)
		if prob, ok := p.(*Problem); ok {
			prob.Detail = item.Label() + ": " + prob.Detail
		}
		return p
	case errors.As(err, &testErr):
		return nginxConfigInvalid(ctx, excerpt(testErr.Output, maxImportExcerpt),
			"nginx rejected the configuration of the import; nothing was saved. Fix or leave out the host that the output names.")
	case errors.Is(err, certs.ErrIssuanceBusy):
		return certsError(ctx, log, err)
	}
	return proxyError(ctx, log, err, "not_found")
}

func registerConfig(h huma.API, d Deps) {
	const tag = "config"

	Register(h, huma.Operation{
		OperationID: "export-config", Method: http.MethodGet, Path: "/api/v1/config/export",
		Summary: "Export the configuration as YAML", Tags: []string{tag},
		Description: "Returns networks, proxy profiles, access lists, DNS credentials, certificates and hosts (kinds proxy, redirect, dead, " +
			"stream) as one YAML document; references between objects use names. With host_id only that host and the objects it uses " +
			"(404 host_not_found for an unknown ID). Without secrets the document holds no secret value, password hash, private key, " +
			"certificate PEM or snippet text; secrets=true includes them in plain text and needs config:export-secrets. " +
			"Recorded in the audit log as config.exported.",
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
		// one read-only transaction: a concurrent change cannot leave a reference without its object
		doc, err := configdoc.ExportSnapshot(ctx, d.Store, d.Certs, wrap,
			configdoc.ExportOptions{HostID: in.HostID, Secrets: in.Secrets, Now: d.Now(), Version: version.Version})
		if err != nil {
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
		Description: "Merges a document from export-config into npme; nothing is ever deleted. Each object is matched to an existing one by " +
			"its natural key (networks, proxy profiles, access lists and DNS credentials by name; certificates by name, else by source and " +
			"domains; hosts by kind and domains, streams by port and protocol) and gets a status: new, update (replaced like a PUT), " +
			"unchanged or blocked (the messages say why). DNS credentials and certificates are only created, never changed. Access-list " +
			"users without password keep their stored password; snippets left out of an export without secrets stay as stored. " +
			"Everything is written in one change with one nginx test and one reload. With dry_run=true nothing is saved and the result " +
			"shows the plan and the nginx config diff; without it, any blocked item answers 422 config_import_blocked. 422 config_invalid " +
			"for a document that is not valid YAML of this format (the detail names the line). Needs settings:write, hosts:write, " +
			"hosts:snippets and certs:write on all resources. Recorded in the audit log per object and as config.imported.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *importConfigInput) (*importConfigOutput, error) {
		if err := importScope(ctx); err != nil {
			return nil, err
		}
		if len(in.Body.YAML) > configdoc.MaxBytes {
			return nil, Err(http.StatusRequestEntityTooLarge, "body_too_large", "The YAML document is larger than 4 MiB.",
				"Split the document, for example export and import one host at a time (export-config with host_id).")
		}
		doc, err := configdoc.Parse([]byte(in.Body.YAML))
		if err != nil {
			// the text can quote document values (also secrets): return it, never log or audit it
			return nil, Err(http.StatusUnprocessableEntity, "config_invalid", err.Error(),
				"Fix the document at the named line; export-config shows the expected format (apiVersion npme/v1, kind Config).")
		}
		extendWriteDeadline(d.Log, in.w, openDeadline)
		a := actorOf(ctx, in.ip)
		res, err := configdoc.Import(ctx, d.Proxy, d.Certs, a, doc, in.DryRun)
		if errors.Is(err, configdoc.ErrBlocked) {
			return nil, configBlocked(res.Plan)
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
				map[string]any{"counts": c}); aerr != nil {
				d.Log.Error("writing audit entry failed", "action", "config.imported", "error", aerr)
			}
		}
		if err != nil {
			return nil, nginxReloadFailed()
		}
		return configImportResponse(res), nil
	})
}
