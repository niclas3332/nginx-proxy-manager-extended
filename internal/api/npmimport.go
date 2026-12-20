package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/npmimport"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// NPMImportUploadPath is the upload operation. The admin server's 1 MiB body limit does not apply to it.
const NPMImportUploadPath = "/api/v1/import/npm/upload"

// SiteUploadsPath is the site upload with a one-time upload URL.
const SiteUploadsPath = "/api/v1/site-uploads"

// AppUploadsPath is the app upload with a one-time upload URL.
const AppUploadsPath = "/api/v1/app-uploads"

// BackupUploadPath is the backup upload (up to 8 GiB, limited by its handler).
const BackupUploadPath = "/api/v1/backups/upload"

// SetupRestorePath is the restore of an uploaded backup before the claim (up to 8 GiB, limited by its handler).
const SetupRestorePath = "/api/v1/setup/restore"

// ConfigImportPath is the YAML config import (up to 4 MiB, limited by its handler).
const ConfigImportPath = "/api/v1/config/import"

// versionsPath matches the site and app upload paths (upload-site-version, upload-app-version).
var versionsPath = regexp.MustCompile(`^/api/v1/(?:sites|apps)/[^/]+/versions$`)

// proxiedUploadPath matches the fleet proxy form of a path (/api/v1/fleet/instances/<id>/api/v1/...) literally: one
// ID segment, no escapes (an escaped slash could make the proxy forward to another path than the one matched).
var proxiedUploadPath = regexp.MustCompile(`^/api/v1/fleet/instances/[^/%]+(/api/v1/[^%]+)$`)

// uploadLimit is the body limit and the read/write deadline of an upload, with the 413 texts of its handler.
type uploadLimit struct {
	maxBytes     int64
	deadline     time.Duration
	detail, hint string
}

// localUpload returns the limit of a local upload path (POST only).
func localUpload(p string) (uploadLimit, bool) {
	const archive = "The archive is larger than 256 MiB."
	switch {
	case p == NPMImportUploadPath:
		return uploadLimit{npmimport.MaxUploadBytes, uploadDeadline, archive,
			"Leave out data/logs: tar czf npm-export.tar.gz --exclude=data/logs data letsencrypt"}, true
	case p == SiteUploadsPath || (versionsPath.MatchString(p) && strings.HasPrefix(p, "/api/v1/sites/")):
		return uploadLimit{sites.MaxUploadBytes, uploadDeadline, archive,
			"Leave large media and source maps out of the build, or serve them from another host."}, true
	case p == AppUploadsPath || (versionsPath.MatchString(p) && strings.HasPrefix(p, "/api/v1/apps/")):
		return uploadLimit{sites.MaxUploadBytes, uploadDeadline, archive,
			"Leave node_modules, build output and large media out of the archive; the build command installs and builds."}, true
	case p == BackupUploadPath || p == SetupRestorePath:
		return uploadLimit{maxBackupUpload, backupTransferDeadline, "The backup is larger than 8 GiB.",
			"Copy the file into the backup folder on the server instead."}, true
	case p == ConfigImportPath:
		// the body limit of import-config (JSON escaping makes a 4 MiB document larger); the instance checks the 4 MiB
		// of the document itself. The deadline covers the upload and the import (openDeadline) on the instance.
		return uploadLimit{maxConfigImportBody, uploadDeadline, "The YAML document is larger than 4 MiB.",
			"Split the document, for example export and import one host at a time (export-config with host_id)."}, true
	}
	return uploadLimit{}, false
}

// uploadOf returns the limit of a local upload path or of its fleet proxy form (never setup/restore: a pre-claim
// restore is never useful through a controller).
func uploadOf(p string) (uploadLimit, bool) {
	if m := proxiedUploadPath.FindStringSubmatch(p); m != nil {
		if m[1] == SetupRestorePath || path.Clean(p) != p {
			return uploadLimit{}, false
		}
		return localUpload(m[1])
	}
	return localUpload(p)
}

// IsUploadPath reports whether a request is one of the uploads (NPM import, site or app version, upload URL, backup,
// config import), to which the admin server's 1 MiB body limit does not apply: their handlers set their own limit.
// The same holds for the fleet proxy form of each (/api/v1/fleet/instances/<id>/api/v1/<upload path>, setup/restore
// excluded): the proxy sets the same limit before it streams the body to the instance, which checks it again.
// The admin host's nginx config has an upload location for the archives and the backup (also in proxy form); the
// config import fits its default location (16 MiB).
func IsUploadPath(method, path string) bool {
	if method != http.MethodPost {
		return false
	}
	_, ok := uploadOf(path)
	return ok
}

// UploadLimitOf returns the body limit and the read/write deadline of the upload at path (a local upload path or its
// fleet proxy form, as IsUploadPath); ok is false for any other path.
func UploadLimitOf(path string) (maxBytes int64, deadline time.Duration, ok bool) {
	l, ok := uploadOf(path)
	return l.maxBytes, l.deadline, ok
}

const (
	uploadDeadline   = 10 * time.Minute // read and write deadline of an upload
	openDeadline     = 5 * time.Minute  // write deadline of path, database and run (the admin host proxies with 300 s)
	maxImportExcerpt = 2 << 10          // nginx output in an import problem
)

// orNull is an object or null. huma's nullable tag supports scalars only, so the schema is oneOf [T, null].
type orNull[T any] struct{ v *T }

func (n orNull[T]) MarshalJSON() ([]byte, error) { return json.Marshal(n.v) }

func (orNull[T]) Schema(r huma.Registry) *huma.Schema {
	return &huma.Schema{OneOf: []*huma.Schema{r.Schema(reflect.TypeFor[T](), true, ""), {Type: "null"}}}
}

type importPathSourceBody struct {
	Path      string `json:"path" doc:"NPME_IMPORT_PATH"`
	Available bool   `json:"available" doc:"The path exists and is a folder"`
}

type importFoundBody struct {
	Database    string `json:"database" doc:"sqlite, mysql, postgres, or empty when the source had no database"`
	LetsEncrypt bool   `json:"letsencrypt" doc:"A letsencrypt folder was found"`
	CustomSSL   bool   `json:"custom_ssl" doc:"A custom_ssl folder was found"`
}

type importSummaryBody struct {
	New      int `json:"new"`
	Exists   int `json:"exists"`
	Merged   int `json:"merged"`
	Blocked  int `json:"blocked"`
	Warnings int `json:"warnings" doc:"Items with at least one warning"`
}

type importIssueBody struct {
	Severity string `json:"severity" doc:"info, warning or blocking"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

type importItemBody struct {
	Key        string            `json:"key" example:"proxy_host:1" doc:"<kind>:<NPM id>; DNS credentials dns_credential:<n>"`
	Kind       string            `json:"kind" doc:"proxy_host, redirection_host, dead_host, stream, access_list, certificate or dns_credential"`
	NPMID      int               `json:"npm_id"`
	Name       string            `json:"name"`
	Summary    string            `json:"summary"`
	Status     string            `json:"status" doc:"new (can be imported), exists (already in npme), merged (same certificate as another one) or blocked"`
	Enabled    bool              `json:"enabled"`
	DependsOn  []string          `json:"depends_on" doc:"Keys of the items this item needs; a run includes them automatically"`
	ExistingID string            `json:"existing_id,omitempty" doc:"status exists: the npme object that is used instead"`
	MergedInto string            `json:"merged_into,omitempty" doc:"status merged: key of the certificate that is imported instead"`
	HasSnippet bool              `json:"has_snippet"`
	Issues     []importIssueBody `json:"issues"`
}

type importCheckBody struct {
	OK      bool            `json:"ok" doc:"The dry run of default_selection passed"`
	Diff    string          `json:"diff" doc:"nginx config diff of the dry run"`
	Problem orNull[Problem] `json:"problem" doc:"Why the dry run failed; null when ok"`
}

type importSessionBody struct {
	ID               string            `json:"id"`
	Source           string            `json:"source" doc:"upload, path, database or api"`
	CreatedAt        time.Time         `json:"created_at"`
	ExpiresAt        time.Time         `json:"expires_at"`
	Found            importFoundBody   `json:"found"`
	NeedsDatabase    bool              `json:"needs_database" doc:"The source had no database.sqlite: open NPM's MySQL/MariaDB or PostgreSQL database next"`
	Summary          importSummaryBody `json:"summary"`
	Items            []importItemBody  `json:"items"`
	DefaultSelection []string          `json:"default_selection" doc:"Every new item (DNS credentials only when a new item needs them)"`
	Check            importCheckBody   `json:"check"`
}

type importSessionOutput struct {
	Body struct {
		Session importSessionBody `json:"session"`
	}
}

type getNPMImportOutput struct {
	Body struct {
		PathSource importPathSourceBody      `json:"path_source"`
		Session    orNull[importSessionBody] `json:"session" doc:"The current session; null when there is none"`
	}
}

type uploadNPMImportInput struct {
	clientInfo
	body io.Reader
	w    http.ResponseWriter
}

// Resolve keeps the request body unread (huma does not read a binary body without a Body field) and the
// ResponseWriter for the deadlines and the size limit.
func (in *uploadNPMImportInput) Resolve(ctx huma.Context) []error {
	in.clientInfo.Resolve(ctx)
	in.body = ctx.BodyReader()
	_, in.w = humago.Unwrap(ctx)
	return nil
}

// extendWriteDeadline replaces the server's 60 s write timeout with now + d: reading the NPM data, DNS checks and
// nginx rounds can take longer. A writer without deadlines (tests, MCP) is logged at debug.
func extendWriteDeadline(log *slog.Logger, w http.ResponseWriter, d time.Duration) {
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d)); err != nil {
		log.Debug("extend the write deadline", "error", err)
	}
}

type openNPMImportPathInput struct {
	clientInfo
	w    http.ResponseWriter
	Body struct {
		Path string `json:"path" maxLength:"512" doc:"Folder relative to NPME_IMPORT_PATH; empty for NPME_IMPORT_PATH itself"`
	}
}

// Resolve keeps the ResponseWriter for the write deadline.
func (in *openNPMImportPathInput) Resolve(ctx huma.Context) []error {
	in.clientInfo.Resolve(ctx)
	_, in.w = humago.Unwrap(ctx)
	return nil
}

type openNPMImportDatabaseInput struct {
	clientInfo
	w    http.ResponseWriter
	Body struct {
		Engine   string `json:"engine" enum:"mysql,postgres" doc:"mysql (also MariaDB) or postgres"`
		Host     string `json:"host" minLength:"1" maxLength:"253"`
		Port     int    `json:"port" minimum:"1" maximum:"65535"`
		User     string `json:"user" maxLength:"256"`
		Password string `json:"password" writeOnly:"true" doc:"Used for this connection only; never stored or returned"`
		Name     string `json:"name" maxLength:"128" doc:"Database name"`
		TLS      string `json:"tls,omitempty" enum:"off,verify,ca,skip_verify" doc:"off: no verified TLS (MySQL plain, PostgreSQL tries TLS without checking it); verify: TLS checked against the system roots; ca: TLS checked against ca_pem; skip_verify: TLS without any check (insecure). Default: off for a private address (private ranges, loopback, a container name), verify otherwise"`
		CAPEM    string `json:"ca_pem,omitempty" maxLength:"65536" doc:"tls ca: the CA certificate(s) in PEM that signed the server certificate; used for this connection only"`
	}
}

// Resolve keeps the ResponseWriter for the write deadline.
func (in *openNPMImportDatabaseInput) Resolve(ctx huma.Context) []error {
	in.clientInfo.Resolve(ctx)
	_, in.w = humago.Unwrap(ctx)
	return nil
}

type openNPMImportAPIInput struct {
	clientInfo
	w    http.ResponseWriter
	Body struct {
		URL      string `json:"url" minLength:"1" maxLength:"2048" example:"http://npm.example.test:81" doc:"Address of the NPM admin interface (usually port 81)"`
		Email    string `json:"email" minLength:"1" maxLength:"254" doc:"Email of an NPM administrator"`
		Password string `json:"password" minLength:"1" maxLength:"1024" writeOnly:"true" doc:"Used for this call only; never stored or returned"`
		TOTPCode string `json:"totp_code,omitempty" maxLength:"8" writeOnly:"true" doc:"Current two-factor code, when the NPM account has 2FA"`
	}
}

// Resolve keeps the ResponseWriter for the write deadline.
func (in *openNPMImportAPIInput) Resolve(ctx huma.Context) []error {
	in.clientInfo.Resolve(ctx)
	_, in.w = humago.Unwrap(ctx)
	return nil
}

type runNPMImportInput struct {
	clientInfo
	w      http.ResponseWriter
	DryRun bool `query:"dry_run" doc:"Check the import with nginx without saving anything"`
	Body   struct {
		SessionID string   `json:"session_id"`
		Selection []string `json:"selection" minItems:"1" maxItems:"2000" doc:"Keys of new items; the items they depend on are added"`
	}
}

// Resolve keeps the ResponseWriter for the write deadline.
func (in *runNPMImportInput) Resolve(ctx huma.Context) []error {
	in.clientInfo.Resolve(ctx)
	_, in.w = humago.Unwrap(ctx)
	return nil
}

type importRunItemBody struct {
	Key string `json:"key"`
	ID  string `json:"id" doc:"ID of the npme object"`
}

type importCountsBody struct {
	Hosts          int `json:"hosts"`
	AccessLists    int `json:"access_lists"`
	Certificates   int `json:"certificates"`
	DNSCredentials int `json:"dns_credentials"`
}

type importRunResultBody struct {
	DryRun       bool                `json:"dry_run"`
	AutoIncluded []string            `json:"auto_included" doc:"Keys added because selected items need them"`
	Diff         string              `json:"diff"`
	Items        []importRunItemBody `json:"items" doc:"Every imported object in dependency order"`
	Counts       importCountsBody    `json:"counts"`
}

type importRunOutput struct {
	Body importRunResultBody
}

// importScope: the import creates hosts (also admin and stream hosts), snippets, access lists, certificates and DNS
// credentials, so it needs all of these scopes on all resources.
func importScope(ctx context.Context) error {
	p, _ := authz.FromContext(ctx)
	for _, s := range []authz.Scope{authz.ScopeSettingsWrite, authz.ScopeHostsWrite, authz.ScopeHostsSnippets, authz.ScopeCertsWrite} {
		if !p.Can(s, authz.KindAll, "*") {
			return missingScope(s)
		}
	}
	return nil
}

// importError maps an error of the NPM importer to an API problem. Unknown error text never reaches the response:
// it can contain server paths or values of the NPM data (proxyError logs it and answers 500 internal_error).
func importError(ctx context.Context, log *slog.Logger, err error) error {
	var tooBig *http.MaxBytesError
	var item *npmimport.ItemFailure
	var testErr *nginx.TestError
	switch {
	case errors.As(err, &tooBig):
		return Err(http.StatusRequestEntityTooLarge, "body_too_large", "The archive is larger than 256 MiB.",
			"Leave out data/logs: tar czf npm-export.tar.gz --exclude=data/logs data letsencrypt")
	case errors.Is(err, npmimport.ErrNoSession):
		return Err(http.StatusNotFound, "import_session_missing", "There is no import session with this ID.",
			"Upload or open the NPM data first; a session ends after one hour or after an import.")
	case errors.Is(err, npmimport.ErrBusy):
		return Err(http.StatusConflict, "import_busy", "An import or preview is running.",
			"Wait for the running import or preview to finish.")
	case errors.Is(err, npmimport.ErrSourceInvalid):
		return Err(http.StatusUnprocessableEntity, "import_source_invalid", sourceDetail(log, err),
			"Upload a .tar.gz, .tgz, .tar or .zip archive (at most 256 MiB) of NPM's folders data/ and letsencrypt/, "+
				"or choose a folder that contains them.")
	case errors.Is(err, npmimport.ErrPathUnavailable):
		return Err(http.StatusUnprocessableEntity, "import_path_unavailable", err.Error(),
			"Mount NPM's folder read-only at NPME_IMPORT_PATH (default /import), for example -v /path/to/npm:/import:ro, "+
				"and give a folder inside it.")
	case errors.Is(err, npmimport.ErrAPIUnreachable):
		return Err(http.StatusUnprocessableEntity, "npm_api_unreachable", err.Error(),
			"Check the URL of the NPM admin interface (usually http://<host>:81).")
	case errors.Is(err, npmimport.ErrAPILogin):
		return Err(http.StatusUnprocessableEntity, "npm_api_login_failed", err.Error(),
			"Check the email and password of an NPM administrator.")
	case errors.Is(err, npmimport.ErrAPI2FA):
		return Err(http.StatusUnprocessableEntity, "npm_api_2fa_required", err.Error(),
			"Enter the current code of NPM's two-factor authentication.")
	case errors.Is(err, npmimport.ErrDatabase):
		return Err(http.StatusUnprocessableEntity, "npm_database_unreadable", err.Error(),
			"Check host, port, user, password and database name, or upload NPM's data folder with database.sqlite.")
	case errors.Is(err, npmimport.ErrCheckIncomplete):
		return checkIncomplete(ctx, log, err)
	case errors.As(err, &item):
		p := itemProblem(ctx, log, item.Err)
		if prob, ok := p.(*Problem); ok {
			prob.Detail = item.Key + ": " + prob.Detail
		}
		return p
	case errors.As(err, &testErr):
		return importNginxInvalid(ctx, testErr)
	case errors.Is(err, certs.ErrIssuanceBusy):
		return certsError(ctx, log, err)
	}
	return proxyError(ctx, log, err, "not_found")
}

// checkIncomplete is the problem of a preview whose check rounds ran out: nginx_config_invalid with the output when
// nginx rejected the last round, otherwise the code of the last item failure with a plain detail.
func checkIncomplete(ctx context.Context, log *slog.Logger, err error) error {
	const hint = "Deselect the blocked items and the item named in the detail, then preview the import again."
	var testErr *nginx.TestError
	if errors.As(err, &testErr) {
		return importNginxInvalid(ctx, testErr)
	}
	var item *npmimport.ItemFailure
	if !errors.As(err, &item) {
		return Err(http.StatusUnprocessableEntity, "invalid_input", "The preview check did not finish: the dry run still failed.", hint)
	}
	p := itemProblem(ctx, log, item.Err)
	prob, ok := p.(*Problem)
	if !ok || prob.Status >= http.StatusInternalServerError {
		return Err(http.StatusUnprocessableEntity, "invalid_input",
			fmt.Sprintf("The preview check did not finish: the dry run still failed because of %s.", item.Key), hint)
	}
	prob.Detail = "The preview check did not finish. " + item.Key + ": " + prob.Detail
	prob.Hint = hint
	return prob
}

// itemProblem maps the service error of one item (proxy or certs batch).
func itemProblem(ctx context.Context, log *slog.Logger, err error) error {
	var testErr *nginx.TestError
	var certErr *certs.ItemError
	var proxyErr *proxy.ItemError
	switch {
	case errors.As(err, &testErr):
		return importNginxInvalid(ctx, testErr)
	case errors.As(err, &certErr):
		return certsError(ctx, log, certErr.Err)
	case errors.As(err, &proxyErr):
		return proxyError(ctx, log, proxyErr.Err, "not_found")
	}
	return proxyError(ctx, log, err, "not_found")
}

func importNginxInvalid(ctx context.Context, testErr *nginx.TestError) error {
	return nginxConfigInvalid(ctx, excerpt(testErr.Output, maxImportExcerpt),
		"nginx rejected the configuration of the import; nothing was saved. Leave out the item that the output names, or fix its snippet.")
}

// sourceDetail returns the text of a format or limit error of the importer (it wraps only ErrSourceInvalid). Other
// causes (gzip, tar, zip, file system) can name server paths: they are logged and get a fixed text.
func sourceDetail(log *slog.Logger, err error) string {
	if errors.Unwrap(err) == npmimport.ErrSourceInvalid {
		return err.Error()
	}
	log.Info("npm import: source unreadable", "error", err)
	return "The data is not a readable NPM export."
}

// excerpt cuts s to at most n bytes of valid UTF-8.
func excerpt(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + " …"
	}
	return strings.ToValidUTF8(s, "")
}

// importSessionResponse copies only the listed item fields: the mapped objects of a plan item hold passwords, keys
// and DNS values.
func importSessionResponse(ctx context.Context, log *slog.Logger, s npmimport.Session) importSessionBody {
	b := importSessionBody{
		ID: s.ID, Source: s.Source, CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt,
		Found:            importFoundBody{Database: s.Found.Database, LetsEncrypt: s.Found.LetsEncrypt, CustomSSL: s.Found.CustomSSL},
		NeedsDatabase:    s.NeedsDatabase,
		Items:            make([]importItemBody, 0, len(s.Plan.Items)),
		DefaultSelection: append([]string{}, s.Plan.DefaultSelection()...),
		Check:            importCheckBody{OK: s.Check.OK, Diff: s.Check.Diff},
	}
	for _, it := range s.Plan.Items {
		switch it.Status {
		case npmimport.StatusNew:
			b.Summary.New++
		case npmimport.StatusExists:
			b.Summary.Exists++
		case npmimport.StatusMerged:
			b.Summary.Merged++
		case npmimport.StatusBlocked:
			b.Summary.Blocked++
		}
		if slices.ContainsFunc(it.Issues, func(is npmimport.Issue) bool { return is.Severity == npmimport.SeverityWarning }) {
			b.Summary.Warnings++
		}
		issues := make([]importIssueBody, 0, len(it.Issues))
		for _, is := range it.Issues {
			issues = append(issues, importIssueBody{Severity: is.Severity, Code: is.Code, Message: is.Message})
		}
		b.Items = append(b.Items, importItemBody{
			Key: it.Key, Kind: it.Kind, NPMID: it.NPMID, Name: it.Name, Summary: it.Summary, Status: it.Status, Enabled: it.Enabled,
			DependsOn: append([]string{}, it.DependsOn...), ExistingID: it.ExistingID, MergedInto: it.MergedInto,
			HasSnippet: it.HasSnippet, Issues: issues,
		})
	}
	if s.Check.Err != nil {
		var p *Problem
		if errors.As(importError(ctx, log, s.Check.Err), &p) {
			b.Check.Problem = orNull[Problem]{p}
		}
	}
	return b
}

func registerNPMImport(h huma.API, d Deps) {
	const tag = "import"
	// GET builds the check problem again on every call: its unknown errors were logged by the open request.
	quiet := slog.New(slog.DiscardHandler)
	opened := func(ctx context.Context, sess npmimport.Session, err error) (*importSessionOutput, error) {
		if err != nil {
			return nil, importError(ctx, d.Log, err)
		}
		out := &importSessionOutput{}
		out.Body.Session = importSessionResponse(ctx, d.Log, sess)
		return out, nil
	}

	Register(h, huma.Operation{
		OperationID: "get-npm-import", Method: http.MethodGet, Path: "/api/v1/import/npm",
		Summary: "Get the NPM import session",
		Description: "Returns the folder source (NPME_IMPORT_PATH) and the current session (null when there is none). " +
			"Every import operation needs settings:write, hosts:write, hosts:snippets and certs:write on all resources.",
		Tags: []string{tag},
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, _ *struct{}) (*getNPMImportOutput, error) {
		if err := importScope(ctx); err != nil {
			return nil, err
		}
		out := &getNPMImportOutput{}
		out.Body.PathSource.Path, out.Body.PathSource.Available = d.Import.PathSource()
		if sess, ok := d.Import.Current(); ok {
			b := importSessionResponse(ctx, quiet, sess)
			out.Body.Session = orNull[importSessionBody]{&b}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "upload-npm-import", Method: http.MethodPost, Path: NPMImportUploadPath,
		Summary: "Upload NPM data",
		Description: "The body is a .tar.gz, .tgz, .tar or .zip archive (at most 256 MiB) of NPM's folders data/ and letsencrypt/, " +
			"for example from `tar czf npm-export.tar.gz --exclude=data/logs data letsencrypt`. Replaces the current session. " +
			"Nothing of the archive stays on disk; the preview checks the default selection with nginx (dry run).",
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
		RequestBody: &huma.RequestBody{
			Required: true,
			Content: map[string]*huma.MediaType{
				"application/octet-stream": {Schema: &huma.Schema{Type: "string", Format: "binary"}},
			},
		},
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *uploadNPMImportInput) (*importSessionOutput, error) {
		if err := importScope(ctx); err != nil {
			return nil, err
		}
		rc := http.NewResponseController(in.w)
		deadline := time.Now().Add(uploadDeadline)
		if err := rc.SetReadDeadline(deadline); err != nil { // not supported by every writer (tests)
			d.Log.Debug("npm import upload: set the read deadline", "error", err)
		}
		if err := rc.SetWriteDeadline(deadline); err != nil {
			d.Log.Debug("npm import upload: set the write deadline", "error", err)
		}
		body := http.MaxBytesReader(in.w, io.NopCloser(in.body), npmimport.MaxUploadBytes)
		sess, err := d.Import.OpenUpload(ctx, actorOf(ctx, in.ip), body)
		return opened(ctx, sess, err)
	})

	Register(h, huma.Operation{
		OperationID: "open-npm-import-path", Method: http.MethodPost, Path: "/api/v1/import/npm/path",
		Summary:       "Open NPM data from the server folder",
		Description:   "Reads NPM's data from a folder below NPME_IMPORT_PATH (mounted read-only). Replaces the current session.",
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *openNPMImportPathInput) (*importSessionOutput, error) {
		if err := importScope(ctx); err != nil {
			return nil, err
		}
		extendWriteDeadline(d.Log, in.w, openDeadline)
		sess, err := d.Import.OpenPath(ctx, actorOf(ctx, in.ip), in.Body.Path)
		return opened(ctx, sess, err)
	})

	Register(h, huma.Operation{
		OperationID: "open-npm-import-database", Method: http.MethodPost, Path: "/api/v1/import/npm/database",
		Summary: "Open NPM's MySQL/MariaDB or PostgreSQL database",
		Description: "Reads NPM's database (read-only). The certificate files of the current session (upload or folder) are kept. " +
			"Replaces the current session. The password is used for this connection only. " +
			"tls chooses the TLS mode; without it a private address connects as before (off) and any other address needs a verified TLS connection (verify).",
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *openNPMImportDatabaseInput) (*importSessionOutput, error) {
		if err := importScope(ctx); err != nil {
			return nil, err
		}
		extendWriteDeadline(d.Log, in.w, openDeadline)
		b := in.Body
		sess, err := d.Import.OpenDatabase(ctx, actorOf(ctx, in.ip), npmimport.DBConn{
			Engine: b.Engine, Host: b.Host, Port: b.Port, User: b.User, Password: b.Password, Name: b.Name,
			TLS: b.TLS, CAPEM: b.CAPEM,
		})
		return opened(ctx, sess, err)
	})

	Register(h, huma.Operation{
		OperationID: "open-npm-import-api", Method: http.MethodPost, Path: "/api/v1/import/npm/api",
		Summary: "Open a running NPM through its API",
		Description: "Logs in to the admin interface of a running Nginx Proxy Manager 2 and reads its hosts, access lists and certificates. " +
			"Let's Encrypt certificates come with their key; NPM's API does not return the keys of uploaded certificates, DNS credentials or access list passwords. " +
			"Replaces the current session. The password and the 2FA code are used for this call only.",
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *openNPMImportAPIInput) (*importSessionOutput, error) {
		if err := importScope(ctx); err != nil {
			return nil, err
		}
		extendWriteDeadline(d.Log, in.w, openDeadline)
		b := in.Body
		sess, err := d.Import.OpenAPI(ctx, actorOf(ctx, in.ip), npmimport.APIConn{URL: b.URL, Email: b.Email, Password: b.Password, TOTPCode: b.TOTPCode})
		return opened(ctx, sess, err)
	})

	Register(h, huma.Operation{
		OperationID: "run-npm-import", Method: http.MethodPost, Path: "/api/v1/import/npm/run",
		Summary: "Import the selected NPM items",
		Description: "Imports the selection and the items it depends on in one atomic change (one nginx test, one reload). " +
			"With dry_run=true nothing is saved. After an import the session ends. An error caused by one item starts its detail with the item key.",
		Tags: []string{tag},
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *runNPMImportInput) (*importRunOutput, error) {
		if err := importScope(ctx); err != nil {
			return nil, err
		}
		extendWriteDeadline(d.Log, in.w, openDeadline)
		res, err := d.Import.Run(ctx, actorOf(ctx, in.ip), npmimport.RunInput{SessionID: in.Body.SessionID, Selection: in.Body.Selection}, in.DryRun)
		if err != nil {
			return nil, importError(ctx, d.Log, err)
		}
		out := &importRunOutput{Body: importRunResultBody{
			DryRun: res.DryRun, AutoIncluded: append([]string{}, res.AutoIncluded...), Diff: res.Diff,
			Items: make([]importRunItemBody, 0, len(res.Items)),
			Counts: importCountsBody{Hosts: res.Counts["hosts"], AccessLists: res.Counts["access_lists"],
				Certificates: res.Counts["certificates"], DNSCredentials: res.Counts["dns_credentials"]},
		}}
		for _, it := range res.Items {
			out.Body.Items = append(out.Body.Items, importRunItemBody{Key: it.Key, ID: it.ID})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-npm-import", Method: http.MethodDelete, Path: "/api/v1/import/npm",
		Summary: "Discard the NPM import session", Tags: []string{tag}, DefaultStatus: http.StatusNoContent,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, _ *struct{}) (*struct{}, error) {
		if err := importScope(ctx); err != nil {
			return nil, err
		}
		if err := d.Import.Discard(); err != nil {
			return nil, importError(ctx, d.Log, err)
		}
		return nil, nil
	})
}
