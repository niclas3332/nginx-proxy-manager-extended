package builds

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/buildq"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Targets gives the builds service the sites and apps its sources deploy to. It is implemented in server.go over
// sites.Service and apps.Service.
type Targets interface {
	// Resolve finds the site or app by ID or name: Kind, ID, Name; for apps also UID (the app's uid), ConnectPorts,
	// RuntimeKind, RuntimeVersion and Env (the full app env); SandboxAvailable and Protections for both. A missing
	// target is the target service's not-found error.
	Resolve(ctx context.Context, kind TargetKind, ref string) (Target, error)
	// HostsOf returns the IDs of the hosts that serve the target and the domains of its preview hosts
	// ("*.preview.example.test" or "preview.example.test").
	HostsOf(ctx context.Context, kind TargetKind, id string) (hostIDs, previewBases []string, err error)
	// DeletePreview removes the preview of slug (site link and version, or app instance and version). A slug
	// without a preview is ErrPreviewNotFound of this package.
	DeletePreview(ctx context.Context, kind TargetKind, id, slug string) error
	// PreviewsAvailable reports whether previews of this target kind can run, and why not.
	PreviewsAvailable(kind TargetKind) (bool, string)
	// SetStartCommand writes command into the app's start command (apply_start_command, Ruling 10).
	SetStartCommand(ctx context.Context, a Actor, appID, command string) error
}

// Options are the dependencies of the builds service.
type Options struct {
	Store    *store.Store
	Box      *secretbox.Box
	Audit    *audit.Logger
	Events   events.Publisher
	Metrics  *metrics.Metrics
	Git      Git
	Pipeline *Pipeline
	Slot     *buildq.Slot
	Targets  Targets
	Logs     *LogStore
	// BuildsDir is <data>/builds; AllowFileURLs accepts file:// repositories (tests only).
	BuildsDir     string
	AllowFileURLs bool
	Now           func() time.Time
	Log           *slog.Logger
}

// Actor is who changes a source: the principal and the client IP for the audit log.
type Actor struct {
	Principal authz.Principal
	IP        string
}

// SourceInput is a new or changed git source. Token nil keeps the stored token (update); BuildEnv entries without a
// value keep the stored value of a secret variable with the same name. WebhookSecret (nil = generate or keep) sets an
// own webhook secret, for example the signing token GitLab generates (whsec_…); it turns the webhook on.
type SourceInput struct {
	TargetKind                   TargetKind
	TargetRef, RepoURL, AuthKind string
	Token                        *string
	TokenUsername, Branch        string
	Enabled, AutoDeploy          bool
	AutoInstallRuntime           bool
	PollIntervalSeconds          int
	Webhook                      bool
	WebhookSecret                *string
	Submodules, LFS              bool
	Build                        Overrides
	BuildEnv                     []apps.EnvInput
	Previews                     PreviewSettings
	ApplyStartCommand            bool
}

// SourceView is a source as the API shows it. The embedded Source never carries the token, the deploy key seed or
// the webhook secret (TokenSet and WebhookEnabled say whether they exist). NewWebhookSecret is set only by the
// Update that turned the webhook on: it is shown once.
type SourceView struct {
	Source
	TargetName                         string
	KeyFingerprint, HostKeyFingerprint string
	WebhookURLs                        []string
	Branches                           []Branch
	LastBuild                          *Build
	Queue                              int
	TokenSet, WebhookEnabled           bool
	NewWebhookSecret                   string
}

// Created is the result of Create; WebhookSecret is shown once. Warning is set when the source was created but a
// later step (the start command of apply_start_command) failed.
type Created struct {
	Source        SourceView
	WebhookSecret string
	Warning       string
}

// TestResult is the outcome of Test: the remote branches, or the error with its API code and, for SSH, the host key
// that needs a confirmation (status unknown) or does not match.
type TestResult struct {
	OK          bool
	Branches    []string
	HostKey     *gitsrc.HostKeyError
	Error, Code string
}

var (
	// ErrPreviewUnavailable: previews were enabled on a target kind that cannot run them (409 preview_unavailable).
	ErrPreviewUnavailable = errors.New("previews are not available")
	// ErrWebhookRateLimited: more than 30 accepted webhook deliveries for one source within a minute (429).
	ErrWebhookRateLimited = errors.New("too many webhook deliveries for this source")
	// ErrSourceBusy: a build of the source runs, the action must wait (409).
	ErrSourceBusy = errors.New("a build of this source is running; try again when it has finished")

	errCancelled      = errors.New("the build was cancelled")
	errShutdown       = errors.New("the build was cancelled because npme is shutting down")
	errTargetDeleted  = errors.New("the build was cancelled because its target is being deleted")
	errSourceDeleted  = errors.New("the build was cancelled because its git source was deleted")
	errSourceDisabled = errors.New("the build was cancelled because its git source was disabled")
	errBranchDeleted  = errors.New("the branch was deleted")
	errPreviewGone    = errors.New("the preview was deleted")
)

// interruptedText starts the error of a build that ran when npme stopped without a shutdown (Load).
const interruptedText = "interrupted by a restart"

const (
	tickInterval     = 5 * time.Second
	maxParallelPolls = 4
	pollTimeout      = 30 * time.Second
	detectTimeout    = 3 * time.Minute
	maxQueued        = 50
	maxPollBackoff   = 30 * time.Minute
	failuresForEvent = 3
	webhookLimit     = 30 // accepted deliveries per source per minute
	cancelWait       = 15 * time.Second
	housekeepEvery   = time.Hour
	defaultTokenUser = "x-access-token"
)

// active is the build the worker runs.
type active struct {
	b      Build
	cancel context.CancelCauseFunc
	done   chan struct{}
}

// Service runs git sources: polling and webhooks, the build queue, branch and preview sync, events and metrics.
type Service struct {
	// onChange is called after a build was queued, started or ended (SetOnChange)
	onChange  atomic.Pointer[func()]
	st        *store.Store
	repo      *Repo
	hostsRepo *hosts.Repo
	audit     *audit.Logger
	events    events.Publisher
	metrics   *metrics.Metrics
	git       Git
	sandbox   Sandbox
	slot      *buildq.Slot
	fetch     *buildq.Fetch // polls, Test, TrustHostKey and detect: at most 2 git network reads at once
	targets   Targets
	logs      *LogStore
	buildsDir string
	allowFile bool
	now       func() time.Time
	log       *slog.Logger
	// run runs one build; the Pipeline in production, a fake in tests.
	run func(ctx context.Context, src Source, t Target, b Build, remote gitsrc.Remote) Result

	// mu is the builds mutex (lock order: before the sites/apps mutexes and proxy.mu). It guards every
	// read-modify-write of sources, branches and queued/running builds, and the fields below.
	mu         sync.Mutex
	settings   Settings
	running    *active
	closed     bool
	stopWorker context.CancelFunc
	pollGen    map[string]int    // source ID → poll_now requests since start (a request during a poll is kept)
	pollReason map[string]string // source ID → trigger of the pending poll_now (webhook, manual)
	polling    map[string]bool
	// deleting holds sources whose builds were stopped for a delete (until the given time): nothing is queued, polled
	// or started for them, so no build deploys into a target after its source or the target itself was deleted.
	deleting map[string]time.Time
	hooks    map[string][]time.Time // source ID → accepted webhook deliveries within the last minute
	wake     chan struct{}

	statsMu  sync.Mutex
	queued   int
	previews map[string]float64
}

// New creates the service. Call Load before Run.
func New(o Options) *Service {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	log := o.Log
	if log == nil {
		log = slog.Default()
	}
	var ev events.Publisher = events.Nop{}
	if o.Events != nil {
		ev = o.Events
	}
	s := &Service{
		st: o.Store, repo: NewRepo(o.Store, o.Box, now), hostsRepo: hosts.NewRepo(o.Store, now), audit: o.Audit, events: ev,
		metrics: o.Metrics, git: o.Git, slot: o.Slot, fetch: buildq.NewFetch(), targets: o.Targets, logs: o.Logs, buildsDir: o.BuildsDir,
		allowFile: o.AllowFileURLs, now: now, log: log, settings: DefaultSettings(),
		pollGen: map[string]int{}, pollReason: map[string]string{}, polling: map[string]bool{}, deleting: map[string]time.Time{}, hooks: map[string][]time.Time{},
		wake: make(chan struct{}, 1), previews: map[string]float64{},
	}
	s.repo.held = s.heldBuildUIDs
	if o.Pipeline != nil {
		s.run = o.Pipeline.Run
		s.sandbox = o.Pipeline.Sandbox
		if o.Pipeline.OnStage == nil {
			o.Pipeline.OnStage = s.setStage
		}
	}
	return s
}

// setStage stores the stage a running build has reached (Pipeline.OnStage).
func (s *Service) setStage(buildID string, st Stage) {
	if _, err := s.repo.exec(context.Background(), s.db(), "UPDATE builds SET stage = ? WHERE id = ? AND status = ?", string(st), buildID, string(StatusRunning)); err != nil {
		s.log.Warn("storing the stage of a git build failed", "build", buildID, "error", err)
	}
}

// isDeleting reports whether the source is being deleted. Caller holds s.mu.
func (s *Service) isDeleting(sourceID string) bool {
	until, ok := s.deleting[sourceID]
	if ok && !s.now().Before(until) {
		delete(s.deleting, sourceID)
		return false
	}
	return ok
}

func (s *Service) db() *sql.DB { return s.st.DB }

func (s *Service) stamp() time.Time { return time.UnixMilli(s.now().UnixMilli()).UTC() }

// ---- start, run, stop ----

// Load prepares the folders (<BuildsDir> 0700 when missing, .tmp emptied, logs), reads the settings, marks builds
// that ran when npme stopped as failed ("interrupted by a restart"; queued builds stay queued) and removes workspaces
// and logs of sources and builds that no longer exist. Run it after sites and apps are loaded, before nginx starts.
// An interrupted production build is built again once; when the same commit was interrupted before (it may crash
// npme), it stays failed with *.deploy_failed until a new commit arrives or a build is started by hand (A-I3).
func (s *Service) Load(ctx context.Context) error {
	if s.buildsDir != "" {
		if _, err := mkdir(s.buildsDir, 0o700); err != nil {
			return err
		}
		tmp := filepath.Join(s.buildsDir, ".tmp")
		if err := os.RemoveAll(tmp); err != nil {
			return fmt.Errorf("builds: empty %s: %w", tmp, err)
		}
		for _, d := range []string{tmp, filepath.Join(s.buildsDir, "logs")} {
			if _, err := mkdir(d, 0o700); err != nil {
				return err
			}
		}
	}
	set, err := s.repo.LoadSettings(ctx)
	if err != nil {
		s.log.Warn("the stored build settings are unreadable; using the defaults until they are saved again", "error", err)
		set = DefaultSettings()
	}
	s.mu.Lock()
	s.settings = set
	s.mu.Unlock()
	running, err := s.repo.BuildsByStatus(ctx, s.db(), StatusRunning)
	if err != nil {
		return fmt.Errorf("builds: %w", err)
	}
	for _, b := range running {
		before, err := s.repo.CountInterrupted(ctx, s.db(), b)
		if err != nil {
			return fmt.Errorf("builds: %w", err)
		}
		b.Status, b.Error, b.FinishedAt = StatusFailed, interruptedText, s.stamp()
		if before > 0 {
			b.Error = interruptedText + " again; not built again until a new commit arrives or a build is started by hand"
		}
		if err := s.repo.UpdateBuild(ctx, s.db(), b); err != nil {
			return fmt.Errorf("builds: %w", err)
		}
		switch {
		case before == 0:
			s.mu.Lock()
			s.retryLater(ctx, b, b.Commit.SHA)
			s.mu.Unlock()
		case b.PreviewSlug == "":
			t, _ := s.targets.Resolve(ctx, b.TargetKind, b.TargetID)
			s.publishFailed(ctx, b, t)
		}
	}
	s.cleanOrphans(ctx)
	s.refreshStats(ctx)
	return nil
}

// Run runs the scheduler (Ruling 15), the queue worker and the hourly housekeeping (prune, preview TTL, orphan
// files) until ctx ends.
func (s *Service) Run(ctx context.Context) {
	wctx, stop := context.WithCancel(ctx)
	defer stop()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.stopWorker = stop
	s.mu.Unlock()
	var wg sync.WaitGroup
	wg.Go(func() { s.scheduler(ctx) })
	wg.Go(func() { s.worker(wctx) })
	wg.Go(func() {
		t := time.NewTicker(housekeepEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.housekeeping(ctx)
			}
		}
	})
	wg.Wait()
}

// Shutdown stops the worker from starting builds, cancels a running build and waits for it up to 15 s (or ctx).
func (s *Service) Shutdown(ctx context.Context) {
	s.mu.Lock()
	s.closed = true
	act := s.running
	if act != nil {
		act.cancel(errShutdown)
	}
	stop := s.stopWorker
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
	if act != nil {
		select {
		case <-act.done:
		case <-ctx.Done():
		case <-time.After(cancelWait):
			s.log.Warn("a git build did not stop within 15 s", "build", act.b.ID)
		}
	}
}

// SetOnChange sets fn, called after a build was queued, started or ended. It may run while the service mutex is
// held, so fn must not block and must not call the service. nil removes it.
func (s *Service) SetOnChange(fn func()) {
	if fn == nil {
		s.onChange.Store(nil)
		return
	}
	s.onChange.Store(&fn)
}

func (s *Service) changed() {
	if fn := s.onChange.Load(); fn != nil {
		(*fn)()
	}
}

func (s *Service) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// CurrentSettings returns the build settings in memory (for Pipeline.Settings).
func (s *Service) CurrentSettings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// QueueLength is the number of queued git builds (npme_build_queue_length).
func (s *Service) QueueLength() float64 {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	return float64(s.queued)
}

// PreviewCounts is the number of previews by target kind (npme_previews).
func (s *Service) PreviewCounts() map[string]float64 {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	out := map[string]float64{"site": 0, "app": 0}
	for k, v := range s.previews {
		out[k] = v
	}
	return out
}

func (s *Service) refreshStats(ctx context.Context) {
	q, err := s.repo.BuildsByStatus(ctx, s.db(), StatusQueued)
	if err != nil {
		return
	}
	prev := map[string]float64{}
	rows, err := s.db().QueryContext(ctx, s.st.Rebind("SELECT s.target_kind, COUNT(*) FROM git_branches b JOIN git_sources s ON s.id = b.source_id "+
		"WHERE b.preview_slug <> '' AND b.status = '' AND b.branch <> s.branch GROUP BY s.target_kind"))
	if err == nil {
		for rows.Next() {
			var (
				kind string
				n    int
			)
			if rows.Scan(&kind, &n) == nil {
				prev[kind] = float64(n)
			}
		}
		rows.Close()
	}
	s.statsMu.Lock()
	s.queued, s.previews = len(q), prev
	s.statsMu.Unlock()
}

// ---- audit, metrics, helpers ----

func (s *Service) auditLog(ctx context.Context, a Actor, action string, src Source, details map[string]any) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, action, "git_source", src.ID, details); err != nil {
		s.log.Error("writing audit entry failed", "action", action, "target", src.ID, "error", err)
	}
}

func (s *Service) buildMetric(kind TargetKind, st Status, d time.Duration) {
	if s.metrics != nil {
		s.metrics.Build(string(kind), string(st), d)
	}
}

// scrubbedError keeps the sentinel of err for errors.Is/As but shows a scrubbed, cut text.
type scrubbedError struct {
	text string
	err  error
}

func (e *scrubbedError) Error() string { return e.text }
func (e *scrubbedError) Unwrap() error { return e.err }

// scrubErr returns err with its text scrubbed of the source's secrets and cut to 500 characters.
func scrubErr(src Source, err error) error {
	if err == nil {
		return nil
	}
	return &scrubbedError{text: errText(src, err), err: err}
}

func errText(src Source, err error) string {
	return cut(NewScrubber(src.Token, src.WebhookSecret).Scrub(err.Error()), maxErrorText)
}

// ErrorCode is the API code of a git error (Test, poll errors): host_key_unknown, host_key_mismatch,
// git_auth_failed, git_repo_not_found, branch_not_found, repo_too_large, git_unreachable, or git_error.
func ErrorCode(err error) string {
	var he *gitsrc.HostKeyError
	switch {
	case errors.As(err, &he) && he.Status == gitsrc.HostKeyUnknown:
		return "host_key_unknown"
	case errors.As(err, &he):
		return "host_key_mismatch"
	case errors.Is(err, gitsrc.ErrAuth):
		return "git_auth_failed"
	case errors.Is(err, gitsrc.ErrRepoNotFound):
		return "git_repo_not_found"
	case errors.Is(err, gitsrc.ErrBranchNotFound):
		return "branch_not_found"
	case errors.Is(err, gitsrc.ErrTooLarge):
		return "repo_too_large"
	case errors.Is(err, gitsrc.ErrUnreachable):
		return "git_unreachable"
	}
	return "git_error"
}

// remote is the repository of src with its credential.
func (s *Service) remote(src Source) (gitsrc.Remote, error) {
	u, err := gitsrc.ParseURL(src.RepoURL, s.allowFile)
	if err != nil {
		return gitsrc.Remote{}, err
	}
	return gitsrc.Remote{URL: u, Auth: gitsrc.Auth{Kind: src.AuthKind, Seed: src.SSHSeed, TokenUser: src.TokenUsername,
		Token: src.Token, HostKey: src.HostKey}, Submodules: src.Submodules, LFS: src.LFS}, nil
}

// listHeads runs ls-remote with the 30 s deadline of Ruling 15; the error text is scrubbed.
func (s *Service) listHeads(ctx context.Context, src Source) (map[string]string, error) {
	r, err := s.remote(src)
	if err != nil {
		return nil, err
	}
	release, err := s.fetch.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	heads, err := s.git.ListHeads(ctx, r)
	return heads, scrubErr(src, err)
}

// previewEnv keeps the variables marked for previews (Ruling 20).
func previewEnv(env []apps.EnvVar) []apps.EnvVar {
	var out []apps.EnvVar
	for _, e := range env {
		if e.Preview {
			out = append(out, e)
		}
	}
	return out
}

// target resolves the target of a build of src: site builds run as the source's build uid with its build env (preview
// builds of a site as the source's preview build uid), preview builds get only the preview variables. The uid of an
// app preview build is the preview's own; the pipeline sets it (apps.Service.PrepareBuild).
func (s *Service) target(ctx context.Context, src Source, preview bool) (Target, error) {
	t, err := s.targets.Resolve(ctx, src.TargetKind, src.TargetID)
	if err != nil {
		return Target{}, err
	}
	t.Kind = src.TargetKind
	if src.TargetKind == TargetSite {
		t.UID, t.Env = src.BuildUID, src.BuildEnv
		if src.BuildUID <= BuildUIDBase || src.BuildUID > BuildUIDBase+MaxBuildSlots {
			// above 214999 the uid would be the preview build uid of another source
			return Target{}, fmt.Errorf("builds: build slot out of range (build uid %d)", src.BuildUID)
		}
		if preview {
			t.UID = src.BuildUID + PreviewBuildUIDOffset
			if src.BuildUID <= BuildUIDBase || t.UID > apps.BuildUIDLast {
				return Target{}, fmt.Errorf("builds: the source has no preview build uid (build uid %d)", src.BuildUID)
			}
		}
	}
	if preview {
		t.Env = previewEnv(t.Env)
	}
	return t, nil
}

func targetPath(kind TargetKind, id string) string {
	if kind == TargetApp {
		return "/apps/" + id + "/git"
	}
	return "/sites/" + id + "/git"
}

// ---- sources ----

// List returns every source with its view.
func (s *Service) List(ctx context.Context) ([]SourceView, error) {
	list, err := s.repo.ListSources(ctx, s.db())
	if err != nil {
		return nil, err
	}
	out := make([]SourceView, 0, len(list))
	for _, src := range list {
		v, err := s.view(ctx, src)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// Get returns one source (ErrNotFound).
func (s *Service) Get(ctx context.Context, id string) (SourceView, error) {
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		return SourceView{}, err
	}
	return s.view(ctx, src)
}

func (s *Service) view(ctx context.Context, src Source) (SourceView, error) {
	v := SourceView{Source: src, TokenSet: src.Token != "", WebhookEnabled: src.WebhookSecret != ""}
	v.Token, v.SSHSeed, v.WebhookSecret = "", nil, ""
	if t, err := s.targets.Resolve(ctx, src.TargetKind, src.TargetID); err == nil {
		v.TargetName = t.Name
	}
	if src.SSHPublic != "" {
		v.KeyFingerprint, _ = gitsrc.KeyFingerprint(src.SSHPublic)
	}
	if src.HostKey != "" {
		v.HostKeyFingerprint, _ = gitsrc.KeyFingerprint(src.HostKey)
	}
	if src.WebhookSecret != "" && src.WebhookID != "" {
		v.WebhookURLs = s.webhookURLs(ctx, src.WebhookID)
	}
	if src.ID == "" { // dry run of Create
		return v, nil
	}
	var err error
	if v.Branches, err = s.repo.Branches(ctx, s.db(), src.ID); err != nil {
		return SourceView{}, err
	}
	last, _, err := s.repo.ListBuilds(ctx, s.db(), BuildFilter{SourceID: src.ID, Limit: 1})
	if err != nil {
		return SourceView{}, err
	}
	if len(last) > 0 {
		v.LastBuild = &last[0]
	}
	queued, err := s.repo.BuildsByStatus(ctx, s.db(), StatusQueued)
	if err != nil {
		return SourceView{}, err
	}
	for _, b := range queued {
		if b.SourceID == src.ID {
			v.Queue++
		}
	}
	return v, nil
}

// webhookURLs are https://<domain>/api/hooks/git/<webhook id> on every enabled host with a deploy endpoint (first
// domain that is not a wildcard).
func (s *Service) webhookURLs(ctx context.Context, webhookID string) []string {
	list, err := s.hostsRepo.ListHosts(ctx, s.db())
	if err != nil {
		s.log.Warn("listing hosts for the webhook URLs failed", "error", err)
		return nil
	}
	var out []string
	for _, h := range list {
		if !h.Enabled || !h.DeployEndpoint || h.CertificateID == "" {
			continue
		}
		for _, d := range h.Domains {
			if !strings.HasPrefix(d, "*") {
				out = append(out, "https://"+d+"/api/hooks/git/"+webhookID)
				break
			}
		}
	}
	return out
}

// validWebhookSecret checks an own webhook secret: 16–200 characters without spaces or control characters; a
// whsec_ secret (Standard Webhooks) must carry at least 16 bytes of base64 after the prefix.
func validWebhookSecret(v string) error {
	switch {
	case len(v) < 16 || len(v) > 200:
		return invalid("webhook_secret", "must have 16 to 200 characters")
	case strings.IndexFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
		return invalid("webhook_secret", "must not contain spaces or control characters")
	}
	if rest, ok := strings.CutPrefix(v, "whsec_"); ok {
		if key, err := base64.StdEncoding.DecodeString(rest); err != nil || len(key) < 16 {
			return invalid("webhook_secret", "a whsec_ secret must be followed by at least 16 bytes in base64")
		}
	}
	return nil
}

func newSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// validBranch checks a branch name: 1–255 bytes, no spaces or control characters, no "..", not starting with "-".
func validBranch(field, b string) error {
	switch {
	case b == "":
		return invalid(field, "is required")
	case len(b) > 255:
		return invalid(field, "must be at most 255 bytes")
	case strings.IndexFunc(b, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
		return invalid(field, "must not contain spaces or control characters")
	case strings.Contains(b, "..") || strings.HasPrefix(b, "-") || strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/"):
		return invalid(field, "is not a valid branch name")
	}
	return nil
}

// mergeBuildEnv applies the input to the stored env: a secret variable without a value keeps its stored value.
func mergeBuildEnv(stored []apps.EnvVar, in []apps.EnvInput) ([]apps.EnvVar, error) {
	old := map[string]apps.EnvVar{}
	for _, e := range stored {
		old[e.Name] = e
	}
	env := make([]apps.EnvVar, 0, len(in))
	for _, v := range in {
		e := apps.EnvVar{Name: v.Name, Secret: v.Secret, Preview: v.Preview}
		switch {
		case v.Value != nil:
			e.Value = *v.Value
		case v.Secret && old[v.Name].Secret:
			e.Value = old[v.Name].Value
		default:
			return nil, invalid("build_env", fmt.Sprintf("%s needs a value", cut(v.Name, 130)))
		}
		env = append(env, e)
	}
	if err := apps.ValidateEnv(env, apps.RuntimeNode); err != nil {
		var ve *hosts.ValidationError
		if errors.As(err, &ve) {
			return nil, invalid("build_env", ve.Reason)
		}
		return nil, err
	}
	return env, nil
}

// apply validates in and writes it into src (old = the stored source for an update, else nil). It generates a deploy
// key when the auth kind becomes ssh_key. The webhook secret is the caller's.
func (s *Service) apply(src *Source, old *Source, in SourceInput, t Target) error {
	u, err := gitsrc.ParseURL(in.RepoURL, s.allowFile)
	if err != nil {
		return err
	}
	src.RepoURL = u.String()
	ssh := u.Scheme == "ssh"
	switch in.AuthKind {
	case AuthNone:
		if ssh {
			return invalid("auth.kind", "SSH repositories need the auth kind ssh_key")
		}
		src.Token, src.TokenUsername, src.SSHSeed, src.SSHPublic = "", "", nil, ""
	case AuthToken:
		switch {
		case ssh:
			return invalid("auth.kind", "SSH repositories need the auth kind ssh_key")
		case u.Scheme != "https":
			return invalid("auth.kind", "a token is only sent over https; use an https:// URL")
		}
		switch {
		case in.Token != nil:
			tok := *in.Token
			if tok == "" {
				return invalid("auth.token", "is required for the auth kind token")
			}
			if len(tok) > 1000 || strings.IndexFunc(tok, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
				return invalid("auth.token", "must be one word of at most 1000 characters")
			}
			src.Token = tok
		case old != nil && old.AuthKind == AuthToken && old.Token != "":
			src.Token = old.Token
		default:
			return invalid("auth.token", "is required for the auth kind token")
		}
		user := strings.TrimSpace(in.TokenUsername)
		if user == "" {
			user = defaultTokenUser
		}
		if len(user) > 100 || strings.IndexFunc(user, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == ':' }) >= 0 {
			return invalid("auth.token_username", "must be one word of at most 100 characters without \":\"")
		}
		src.TokenUsername, src.SSHSeed, src.SSHPublic = user, nil, ""
	case AuthSSHKey:
		if !ssh {
			return invalid("auth.kind", "a deploy key needs an SSH URL (ssh://… or git@host:path)")
		}
		if old == nil || old.AuthKind != AuthSSHKey || len(old.SSHSeed) == 0 {
			k, err := gitsrc.GenerateKey("npme-" + t.Name)
			if err != nil {
				return err
			}
			src.SSHSeed, src.SSHPublic = k.Seed, k.Public
		}
		src.Token, src.TokenUsername = "", ""
	default:
		return invalid("auth.kind", "must be none, ssh_key or token")
	}
	if old != nil && old.HostKey != "" {
		if ou, err := gitsrc.ParseURL(old.RepoURL, s.allowFile); err != nil || ou.Host != u.Host || ou.Port != u.Port || !ssh {
			src.HostKey = "" // the trusted key belongs to another server
		}
	}
	if err := validBranch("branch", in.Branch); err != nil {
		return err
	}
	if p := in.PollIntervalSeconds; p != 0 && (p < 30 || p > 86400) {
		return invalid("poll_interval_seconds", "must be 0 (no polling) or between 30 and 86400")
	}
	o := in.Build
	if err := o.Validate(); err != nil {
		return err
	}
	pv := in.Previews
	if err := pv.Normalize(src.TargetKind); err != nil {
		return err
	}
	if pv.Enabled {
		if ok, reason := s.targets.PreviewsAvailable(src.TargetKind); !ok {
			return fmt.Errorf("%w: %s", ErrPreviewUnavailable, reason)
		}
	}
	if src.TargetKind == TargetApp && len(in.BuildEnv) > 0 {
		return invalid("build_env", "app sources build with the app's environment (app → Env)")
	}
	var stored []apps.EnvVar
	if old != nil {
		stored = old.BuildEnv
	}
	env, err := mergeBuildEnv(stored, in.BuildEnv)
	if err != nil {
		return err
	}
	if len(env) == 0 {
		env = nil
	}
	src.AuthKind, src.Branch, src.Enabled, src.AutoDeploy, src.AutoInstallRuntime = in.AuthKind, in.Branch, in.Enabled, in.AutoDeploy, in.AutoInstallRuntime
	src.Submodules, src.LFS = in.Submodules, in.LFS
	src.PollIntervalSeconds, src.Build, src.Previews, src.BuildEnv = in.PollIntervalSeconds, o, pv, env
	return nil
}

// resolveInput checks the target kind and resolves the target of an input.
func (s *Service) resolveInput(ctx context.Context, kind TargetKind, ref string) (Target, error) {
	if kind != TargetSite && kind != TargetApp {
		return Target{}, invalid("target_kind", "must be site or app")
	}
	if ref == "" {
		return Target{}, invalid("target_id", "is required")
	}
	return s.targets.Resolve(ctx, kind, ref)
}

// startCommand returns the start command apply_start_command writes into the app: the override, else the detected one.
func (s *Service) startCommand(ctx context.Context, src Source) (string, error) {
	if src.Build.StartCommand != nil {
		return *src.Build.StartCommand, nil
	}
	plan, _, err := s.detect(ctx, src, src.Branch)
	if err != nil {
		return "", err
	}
	return plan.StartCommand, nil
}

func auditView(src Source) map[string]any {
	fp := ""
	if src.SSHPublic != "" {
		fp, _ = gitsrc.KeyFingerprint(src.SSHPublic)
	}
	return map[string]any{
		"target_kind": string(src.TargetKind), "target_id": src.TargetID, "repo_url": src.RepoURL, "branch": src.Branch,
		"auth_kind": src.AuthKind, "token_set": src.Token != "", "webhook_enabled": src.WebhookSecret != "",
		"key_fingerprint": fp, "enabled": src.Enabled, "auto_deploy": src.AutoDeploy,
		"poll_interval_seconds": src.PollIntervalSeconds, "previews": src.Previews.Enabled,
		"submodules": src.Submodules, "lfs": src.LFS,
	}
}

// Create connects a site or app to a repository (ErrSourceExists when it has one). A webhook gets its secret here
// (returned once). The first poll runs on the next scheduler tick.
func (s *Service) Create(ctx context.Context, a Actor, in SourceInput, dryRun bool) (Created, error) {
	t, err := s.resolveInput(ctx, in.TargetKind, in.TargetRef)
	if err != nil {
		return Created{}, err
	}
	if _, err := s.repo.SourceByTarget(ctx, s.db(), in.TargetKind, t.ID); err == nil {
		return Created{}, ErrSourceExists
	} else if !errors.Is(err, ErrNotFound) {
		return Created{}, err
	}
	src := Source{TargetKind: in.TargetKind, TargetID: t.ID, NextPollAt: s.stamp()}
	if err := s.apply(&src, nil, in, t); err != nil {
		return Created{}, err
	}
	secret := ""
	switch {
	case in.WebhookSecret != nil:
		if err := validWebhookSecret(*in.WebhookSecret); err != nil {
			return Created{}, err
		}
		secret = *in.WebhookSecret
	case in.Webhook:
		if secret, err = newSecret(); err != nil {
			return Created{}, err
		}
	}
	src.WebhookSecret = secret
	start := ""
	if in.ApplyStartCommand && src.TargetKind == TargetApp {
		if start, err = s.startCommand(ctx, src); err != nil {
			return Created{}, err
		}
	}
	if dryRun {
		v, err := s.view(ctx, src)
		return Created{Source: v}, err
	}
	s.mu.Lock()
	if _, err = s.repo.SourceByTarget(ctx, s.db(), src.TargetKind, src.TargetID); err == nil {
		err = ErrSourceExists // created meanwhile
	} else if errors.Is(err, ErrNotFound) {
		err = s.repo.InsertSource(ctx, s.db(), &src)
	}
	s.mu.Unlock()
	if err != nil {
		return Created{}, err
	}
	s.auditLog(ctx, a, "git_source.created", src, auditView(src))
	// The start command comes after the insert (like Update), so a failed insert never leaves a changed app. The
	// app update has its own tx and reload, so both cannot share one tx; the builds mutex is not held over it
	// because the memory guard takes it. When it fails the source exists: the answer still carries the one-time
	// webhook secret, with a warning (Ruling P18-5).
	warning := ""
	if start != "" {
		if err := s.targets.SetStartCommand(ctx, a, src.TargetID, start); err != nil {
			warning = "The source was created, but setting the start command of the app failed: " + cut(scrubErr(src, err).Error(), 300) +
				". Set it on the app, or save the source again with apply_start_command."
			s.log.Warn("git source created, setting the start command failed", "source", src.ID, "error", scrubErr(src, err))
		}
	}
	v, err := s.view(ctx, src)
	if err != nil {
		return Created{}, err
	}
	return Created{Source: v, WebhookSecret: secret, Warning: warning}, nil
}

// Update changes a source. The target cannot change. Turning the webhook on creates a secret (NewWebhookSecret,
// shown once); turning it off drops it. A changed branch or a source that was enabled is polled on the next tick.
func (s *Service) Update(ctx context.Context, a Actor, id string, in SourceInput, dryRun bool) (SourceView, error) {
	first, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		return SourceView{}, err
	}
	if in.TargetKind != "" && in.TargetKind != first.TargetKind {
		return SourceView{}, invalid("target_kind", "the target of a source cannot change")
	}
	ref := in.TargetRef
	if ref == "" {
		ref = first.TargetID
	}
	t, err := s.targets.Resolve(ctx, first.TargetKind, ref)
	if err != nil {
		return SourceView{}, err
	}
	if t.ID != first.TargetID {
		return SourceView{}, invalid("target_id", "the target of a source cannot change")
	}
	start := ""
	var probe *Source
	if in.ApplyStartCommand && first.TargetKind == TargetApp {
		p := first
		if err := s.apply(&p, &first, in, t); err != nil {
			return SourceView{}, err
		}
		probe = &p
		if start, err = s.startCommand(ctx, p); err != nil {
			if p.AuthKind == AuthSSHKey && !slices.Equal(p.SSHSeed, first.SSHSeed) {
				return SourceView{}, fmt.Errorf("the start command needs the repository, and the new deploy key is not added at the git host yet: "+
					"save the source without apply_start_command, add the deploy key, then apply the start command: %w", err)
			}
			return SourceView{}, err
		}
	}

	s.mu.Lock()
	old, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		s.mu.Unlock()
		return SourceView{}, err
	}
	src := old
	if err := s.apply(&src, &old, in, t); err != nil {
		s.mu.Unlock()
		return SourceView{}, err
	}
	if probe != nil && src.AuthKind == AuthSSHKey && !slices.Equal(src.SSHSeed, old.SSHSeed) {
		src.SSHSeed, src.SSHPublic = probe.SSHSeed, probe.SSHPublic // the key the start command was read with
	}
	newSecretText, customSecret := "", false
	switch {
	case in.WebhookSecret != nil:
		if err := validWebhookSecret(*in.WebhookSecret); err != nil {
			s.mu.Unlock()
			return SourceView{}, err
		}
		customSecret = *in.WebhookSecret != old.WebhookSecret
		src.WebhookSecret = *in.WebhookSecret
	case in.Webhook && old.WebhookSecret == "":
		if newSecretText, err = newSecret(); err != nil {
			s.mu.Unlock()
			return SourceView{}, err
		}
		src.WebhookSecret = newSecretText
	case !in.Webhook:
		src.WebhookSecret = ""
	}
	if src.Branch != old.Branch || (src.Enabled && !old.Enabled) {
		src.NextPollAt = s.stamp()
	}
	if dryRun {
		s.mu.Unlock()
		v, err := s.view(ctx, src)
		return v, err
	}
	err = s.repo.UpdateSource(ctx, s.db(), &src)
	if err == nil && old.Enabled && !src.Enabled {
		s.cancelQueued(ctx, func(b Build) bool { return b.SourceID == src.ID }, errSourceDisabled)
	}
	s.mu.Unlock()
	if err != nil {
		return SourceView{}, err
	}
	s.refreshStats(ctx)
	s.auditLog(ctx, a, "git_source.updated", src, map[string]any{"before": auditView(old), "after": auditView(src)})
	if customSecret {
		s.auditLog(ctx, a, "git_source.webhook_secret_rotated", src, map[string]any{"custom": true})
	}
	if start != "" {
		if err := s.targets.SetStartCommand(ctx, a, src.TargetID, start); err != nil {
			return SourceView{}, fmt.Errorf("the source was saved, but setting the start command failed: %w", err)
		}
	}
	v, err := s.view(ctx, src)
	if err != nil {
		return SourceView{}, err
	}
	v.NewWebhookSecret = newSecretText
	return v, nil
}

// Delete removes a source: its builds are cancelled, its previews deleted, its workspace and logs removed.
func (s *Service) Delete(ctx context.Context, a Actor, id string, dryRun bool) error {
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil || dryRun {
		return err
	}
	defer func() {
		s.mu.Lock()
		delete(s.deleting, src.ID)
		s.mu.Unlock()
	}()
	if err := s.stopSource(ctx, src.ID, errSourceDeleted, 24*time.Hour); err != nil {
		return err
	}
	rows, err := s.repo.Branches(ctx, s.db(), src.ID)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if r.PreviewSlug == "" || (r.Status != "" && r.Status != BranchGone) || r.Name == src.Branch {
			continue
		}
		if err := s.targets.DeletePreview(ctx, src.TargetKind, src.TargetID, r.PreviewSlug); err != nil && !errors.Is(err, ErrPreviewNotFound) {
			s.log.Warn("deleting a preview of a removed git source failed", "source", src.ID, "slug", r.PreviewSlug, "error", err)
		}
	}
	ids, err := s.buildIDs(ctx, src.ID)
	if err != nil {
		return err
	}
	s.removeWorkspace(ctx, src, true)
	s.mu.Lock()
	err = s.repo.DeleteSource(ctx, s.db(), src.ID)
	delete(s.pollGen, src.ID)
	delete(s.pollReason, src.ID)
	delete(s.hooks, src.ID)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if s.logs != nil {
		s.logs.Remove(ids...)
	}
	s.events.Resolve(events.GitSourceFailed, src.ID)
	s.refreshStats(ctx)
	s.auditLog(ctx, a, "git_source.deleted", src, auditView(src))
	return nil
}

func (s *Service) buildIDs(ctx context.Context, sourceID string) ([]string, error) {
	rows, err := s.db().QueryContext(ctx, s.st.Rebind("SELECT id FROM builds WHERE source_id = ?"), sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// RotateKey replaces the deploy key of an ssh_key source and returns the new public key. A dry run checks the source
// and returns no key (a key that is not stored must not reach a repository).
func (s *Service) RotateKey(ctx context.Context, a Actor, id string, dryRun bool) (string, error) {
	s.mu.Lock()
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		s.mu.Unlock()
		return "", err
	}
	if src.AuthKind != AuthSSHKey {
		s.mu.Unlock()
		return "", invalid("auth.kind", "only sources with the auth kind ssh_key have a deploy key")
	}
	if dryRun {
		s.mu.Unlock()
		return "", nil
	}
	name := ""
	if t, err := s.targets.Resolve(ctx, src.TargetKind, src.TargetID); err == nil {
		name = t.Name
	}
	k, err := gitsrc.GenerateKey("npme-" + name)
	if err != nil {
		s.mu.Unlock()
		return "", err
	}
	src.SSHSeed, src.SSHPublic = k.Seed, k.Public
	err = s.repo.UpdateSource(ctx, s.db(), &src)
	s.mu.Unlock()
	if err != nil {
		return "", err
	}
	fp, _ := gitsrc.KeyFingerprint(k.Public)
	s.auditLog(ctx, a, "git_source.key_rotated", src, map[string]any{"fingerprint": fp})
	return k.Public, nil
}

// RotateWebhookSecret creates a new webhook secret (turning the webhook on) and returns it once.
func (s *Service) RotateWebhookSecret(ctx context.Context, a Actor, id string, dryRun bool) (string, error) {
	secret, err := newSecret()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil || dryRun {
		s.mu.Unlock()
		return "", err // a dry run shows no secret
	}
	src.WebhookSecret = secret
	err = s.repo.UpdateSource(ctx, s.db(), &src)
	s.mu.Unlock()
	if err != nil {
		return "", err
	}
	s.auditLog(ctx, a, "git_source.webhook_secret_rotated", src, nil)
	return secret, nil
}

// Test lists the remote branches. A failure is in the result (with its API code), not an error.
func (s *Service) Test(ctx context.Context, id string) (TestResult, error) {
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		return TestResult{}, err
	}
	heads, err := s.listHeads(ctx, src)
	if err != nil {
		res := TestResult{Error: err.Error(), Code: ErrorCode(err)}
		var he *gitsrc.HostKeyError
		if errors.As(err, &he) {
			res.HostKey = he
		}
		return res, nil
	}
	res := TestResult{OK: true, Branches: make([]string, 0, len(heads))}
	for b := range heads {
		res.Branches = append(res.Branches, b)
	}
	slices.Sort(res.Branches)
	return res, nil
}

// TrustHostKey connects to the SSH server of the source without a trusted key and stores the presented key when its
// fingerprint equals fingerprint (Ruling 4). A different key is a *gitsrc.HostKeyError with status mismatch; nothing
// is stored then. Pinned hosts need no confirmation (validation error).
func (s *Service) TrustHostKey(ctx context.Context, a Actor, id, fingerprint string) error {
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		return err
	}
	if src.AuthKind != AuthSSHKey {
		return invalid("fingerprint", "only SSH repositories have host keys")
	}
	probe := src
	probe.HostKey = ""
	_, err = s.listHeads(ctx, probe)
	var he *gitsrc.HostKeyError
	switch {
	case err == nil:
		return invalid("fingerprint", "the host key of this server is built into npme and needs no confirmation")
	case !errors.As(err, &he):
		return err
	case he.Status != gitsrc.HostKeyUnknown:
		return he
	case strings.TrimSpace(fingerprint) != he.Fingerprint:
		return &gitsrc.HostKeyError{Host: he.Host, Port: he.Port, Status: gitsrc.HostKeyMismatch, Fingerprint: he.Fingerprint, Line: he.Line}
	}
	s.mu.Lock()
	cur, err := s.repo.GetSource(ctx, s.db(), id)
	if err == nil {
		if cur.RepoURL != src.RepoURL {
			err = invalid("fingerprint", "the repository URL changed meanwhile; test the source again")
		} else {
			cur.HostKey = he.Line
			err = s.repo.UpdateSource(ctx, s.db(), &cur)
		}
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.auditLog(ctx, a, "git_source.host_key_trusted", src, map[string]any{"host": he.Host, "fingerprint": he.Fingerprint})
	return nil
}

// Detect fetches the head of branch ("" = the production branch) and returns its build plan.
func (s *Service) Detect(ctx context.Context, id, branch string) (Plan, gitsrc.CommitInfo, error) {
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		return Plan{}, gitsrc.CommitInfo{}, err
	}
	if branch == "" {
		branch = src.Branch
	} else if err := validBranch("branch", branch); err != nil {
		return Plan{}, gitsrc.CommitInfo{}, err
	}
	return s.detect(ctx, src, branch)
}

func (s *Service) detect(ctx context.Context, src Source, branch string) (Plan, gitsrc.CommitInfo, error) {
	r, err := s.remote(src)
	if err != nil {
		return Plan{}, gitsrc.CommitInfo{}, err
	}
	r.LFS = false // detection reads small text files only (Ruling P18-2)
	release, err := s.fetch.Acquire(ctx)
	if err != nil {
		return Plan{}, gitsrc.CommitInfo{}, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, detectTimeout)
	defer cancel()
	snap, err := s.git.Snapshot(ctx, r, branch, int64(s.CurrentSettings().RepoMaxMB)<<20)
	if err != nil {
		return Plan{}, gitsrc.CommitInfo{}, scrubErr(src, err)
	}
	defer snap.Close()
	plan, err := Detect(snap.FS, src.TargetKind, src.Build)
	return plan, snap.Commit, err
}

// Trigger queues a manual build of the current head of branch ("" = the production branch; another branch needs an
// active preview), also when that commit was built before, and sets poll_now. Without the app sandbox a build that
// runs repository code is apps.ErrDisabled.
func (s *Service) Trigger(ctx context.Context, a Actor, id, branch string) (Build, error) {
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		return Build{}, err
	}
	if branch == "" {
		branch = src.Branch
	}
	slug := ""
	if branch != src.Branch {
		rows, err := s.repo.Branches(ctx, s.db(), src.ID)
		if err != nil {
			return Build{}, err
		}
		for _, r := range rows {
			if r.Name == branch && r.PreviewSlug != "" && r.Status == "" {
				slug = r.PreviewSlug
			}
		}
		if slug == "" {
			return Build{}, invalid("branch", "only the production branch or a branch with a preview can be built")
		}
	}
	t, err := s.target(ctx, src, slug != "")
	if err != nil {
		return Build{}, err
	}
	if !t.SandboxAvailable {
		if src.TargetKind == TargetApp {
			return Build{}, fmt.Errorf("%w: %w: %s", apps.ErrDisabled, sandbox.ErrUnavailable, NeedsSandboxText)
		}
		plan, _, err := s.detect(ctx, src, branch)
		if err != nil {
			return Build{}, err
		}
		if needsSandbox(plan) {
			return Build{}, fmt.Errorf("%w: %w: %s", apps.ErrDisabled, sandbox.ErrUnavailable, NeedsSandboxText)
		}
	}
	heads, err := s.listHeads(ctx, src)
	if err != nil {
		return Build{}, err
	}
	head, ok := heads[branch]
	if !ok {
		return Build{}, fmt.Errorf("%w: %s", gitsrc.ErrBranchNotFound, branch)
	}
	createdBy := a.Principal.Label
	if createdBy == "" {
		createdBy = TriggerManual
	}
	s.mu.Lock()
	b, err := s.enqueue(ctx, src, branch, slug, head, TriggerManual, createdBy)
	if err == nil {
		s.markBuilt(ctx, src, branch, head)
		s.requestPoll(ctx, src.ID, TriggerManual)
	}
	s.mu.Unlock()
	if err != nil {
		return Build{}, err
	}
	s.refreshStats(ctx)
	s.auditLog(ctx, a, "build.triggered", src, map[string]any{"build_id": b.ID, "branch": branch})
	return b, nil
}

// markBuilt sets built_sha of the branch row (the production row is created when no poll made it yet), so the next
// poll does not queue the same head again. Caller holds s.mu.
func (s *Service) markBuilt(ctx context.Context, src Source, branch, sha string) {
	r, ok, err := s.branch(ctx, src.ID, branch)
	switch {
	case err != nil:
		return
	case !ok && branch == src.Branch:
		r = Branch{SourceID: src.ID, Name: branch, HeadSHA: sha, SeenAt: s.stamp()}
	case !ok || r.BuiltSHA == sha:
		return
	}
	r.BuiltSHA = sha
	if err := s.repo.PutBranch(ctx, s.db(), &r); err != nil {
		s.log.Warn("storing a branch failed", "source", src.ID, "branch", branch, "error", err)
	}
}

// branch returns one branch row of a source.
func (s *Service) branch(ctx context.Context, sourceID, name string) (Branch, bool, error) {
	rows, err := s.repo.Branches(ctx, s.db(), sourceID)
	if err != nil {
		return Branch{}, false, err
	}
	for _, r := range rows {
		if r.Name == name {
			return r, true, nil
		}
	}
	return Branch{}, false, nil
}

// enqueue stores a queued build of branch at sha; a queued build of the same source and branch is superseded. At
// most 50 git builds wait (ErrQueueFull). Caller holds s.mu.
func (s *Service) enqueue(ctx context.Context, src Source, branch, slug, sha, trigger, createdBy string) (Build, error) {
	if s.isDeleting(src.ID) {
		return Build{}, ErrNotFound
	}
	queued, err := s.repo.BuildsByStatus(ctx, s.db(), StatusQueued)
	if err != nil {
		return Build{}, err
	}
	var old []Build
	others := 0
	for _, q := range queued {
		if q.SourceID == src.ID && q.Branch == branch {
			old = append(old, q)
		} else {
			others++
		}
	}
	if others >= maxQueued {
		return Build{}, ErrQueueFull
	}
	tx, err := s.db().BeginTx(ctx, nil)
	if err != nil {
		return Build{}, err
	}
	defer tx.Rollback()
	now := s.stamp()
	for _, o := range old {
		o.Status, o.Error, o.FinishedAt = StatusSuperseded, "a newer commit of the branch was queued", now
		if err := s.repo.UpdateBuild(ctx, tx, o); err != nil {
			return Build{}, err
		}
	}
	b := Build{SourceID: src.ID, Branch: branch, PreviewSlug: slug, Commit: gitsrc.CommitInfo{SHA: sha}, Trigger: trigger,
		Status: StatusQueued, Stage: StageQueued, CreatedBy: createdBy, QueuedAt: now}
	if err := s.repo.InsertBuild(ctx, tx, &b); err != nil {
		return Build{}, err
	}
	if err := tx.Commit(); err != nil {
		return Build{}, err
	}
	for _, o := range old {
		s.buildMetric(o.TargetKind, StatusSuperseded, 0)
	}
	s.signal()
	s.changed()
	return b, nil
}

// cancelQueued cancels the queued builds that match. Caller holds s.mu.
func (s *Service) cancelQueued(ctx context.Context, match func(Build) bool, reason error) {
	queued, err := s.repo.BuildsByStatus(ctx, s.db(), StatusQueued)
	if err != nil {
		s.log.Warn("listing queued builds failed", "error", err)
		return
	}
	for _, b := range queued {
		if !match(b) {
			continue
		}
		b.Status, b.Error, b.FinishedAt = StatusCancelled, reason.Error(), s.stamp()
		if err := s.repo.UpdateBuild(ctx, s.db(), b); err != nil {
			s.log.Warn("cancelling a queued build failed", "build", b.ID, "error", err)
			continue
		}
		s.buildMetric(b.TargetKind, StatusCancelled, 0)
	}
}

// stopSource marks the source as being deleted for hold (nothing is queued, polled or started for it meanwhile),
// cancels its queued builds and the running one, and waits up to 15 s for the running one.
func (s *Service) stopSource(ctx context.Context, sourceID string, cause error, hold time.Duration) error {
	s.mu.Lock()
	s.deleting[sourceID] = s.now().Add(hold)
	s.cancelQueued(ctx, func(b Build) bool { return b.SourceID == sourceID }, cause)
	act := s.running
	if act != nil && act.b.SourceID == sourceID {
		act.cancel(cause)
	} else {
		act = nil
	}
	s.mu.Unlock()
	s.refreshStats(ctx)
	if act == nil {
		return nil
	}
	select {
	case <-act.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(cancelWait):
		return ErrSourceBusy
	}
}

// Cancel cancels a queued or running build (ErrNotCancellable otherwise). A running build is waited for up to 15 s.
func (s *Service) Cancel(ctx context.Context, a Actor, buildID string) (Build, error) {
	s.mu.Lock()
	b, err := s.repo.GetBuild(ctx, s.db(), buildID)
	if err != nil {
		s.mu.Unlock()
		return Build{}, err
	}
	var act *active
	switch {
	case b.Status == StatusQueued:
		b.Status, b.Error, b.FinishedAt = StatusCancelled, errCancelled.Error(), s.stamp()
		if err := s.repo.UpdateBuild(ctx, s.db(), b); err != nil {
			s.mu.Unlock()
			return Build{}, err
		}
		s.buildMetric(b.TargetKind, StatusCancelled, 0)
	case b.Status == StatusRunning && s.running != nil && s.running.b.ID == b.ID:
		act = s.running
		act.cancel(errCancelled)
	default:
		s.mu.Unlock()
		return b, ErrNotCancellable
	}
	s.mu.Unlock()
	if act != nil {
		select {
		case <-act.done:
		case <-ctx.Done():
		case <-time.After(cancelWait):
		}
		if fresh, err := s.repo.GetBuild(ctx, s.db(), buildID); err == nil {
			b = fresh
		}
	}
	s.refreshStats(ctx)
	s.auditLog(ctx, a, "build.cancelled", Source{ID: b.SourceID}, map[string]any{"build_id": b.ID})
	return b, nil
}

// BeforeTargetDelete is called by sites/apps Delete (after Resolve, before the claim, not on a dry run): it cancels
// the builds of the target's source, waits up to 15 s for a running one and removes the source's workspace while
// the target still exists. The source row goes with the target.
func (s *Service) BeforeTargetDelete(ctx context.Context, kind, id string) error {
	src, err := s.repo.SourceByTarget(ctx, s.db(), TargetKind(kind), id)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	// The source row goes with the target; the mark ends after 2 minutes in case the target delete fails.
	if err := s.stopSource(ctx, src.ID, errTargetDeleted, 2*time.Minute); err != nil {
		return err
	}
	s.removeWorkspace(ctx, src, true)
	return nil
}

// CancelForMemory cancels a running site build for the P13 memory guard and reports whether one ran. The build is
// stored as failed with apps.ErrMemoryGuard. App builds are the app's builds already.
func (s *Service) CancelForMemory() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running == nil || s.running.b.TargetKind != TargetSite {
		return false
	}
	s.running.cancel(apps.ErrMemoryGuard)
	return true
}

// ClearCache empties the dependency cache (home) of a source's workspace.
func (s *Service) ClearCache(ctx context.Context, a Actor, id string) error {
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	busy := s.running != nil && s.running.b.SourceID == src.ID
	s.mu.Unlock()
	if busy {
		return ErrSourceBusy
	}
	// The cache of production builds and, for sites, the one of preview builds (an app preview's build cache belongs
	// to the preview and goes with it).
	for i, home := range []string{filepath.Join(s.buildsDir, src.ID, "home"), filepath.Join(s.buildsDir, src.ID, previewWorkspace, "home")} {
		if _, err := os.Lstat(home); err != nil || s.sandbox == nil {
			continue
		}
		t, err := s.cleanTarget(ctx, src, home, i == 0)
		if err != nil {
			return err
		}
		exit, err := s.sandbox.Run(ctx, t, sandbox.Spec{Mode: sandbox.ModeClean, Target: home}, nil, discard{})
		if err == nil && exit.Code != 0 {
			err = fmt.Errorf("emptying the cache exited with code %d", exit.Code)
		}
		if err != nil {
			return err
		}
	}
	s.auditLog(ctx, a, "build.cache_cleared", src, nil)
	return nil
}

type discard struct{}

func (discard) Write(b []byte) (int, error) { return len(b), nil }

// ---- builds ----

// Builds lists builds (newest first) with the next cursor.
func (s *Service) Builds(ctx context.Context, f BuildFilter) ([]Build, string, error) {
	return s.repo.ListBuilds(ctx, s.db(), f)
}

// Build returns one build (ErrBuildNotFound).
func (s *Service) Build(ctx context.Context, id string) (Build, error) {
	return s.repo.GetBuild(ctx, s.db(), id)
}

// ---- settings ----

// Settings returns the stored build settings (defaults when none are stored).
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	return s.repo.LoadSettings(ctx)
}

// UpdateSettings validates and stores the build settings.
func (s *Service) UpdateSettings(ctx context.Context, a Actor, in Settings, dryRun bool) (Settings, error) {
	if err := in.Validate(); err != nil {
		return Settings{}, err
	}
	if dryRun {
		return in, nil
	}
	before := s.CurrentSettings()
	if err := s.repo.SaveSettings(ctx, in); err != nil {
		return Settings{}, err
	}
	s.mu.Lock()
	s.settings = in
	s.mu.Unlock()
	if s.audit != nil {
		if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, "settings.builds_updated", "settings", "builds",
			map[string]any{"before": before, "after": in}); err != nil {
			s.log.Error("writing audit entry failed", "action", "settings.builds_updated", "error", err)
		}
	}
	return in, nil
}

// ---- webhook ----

// Webhook verifies a delivery for the source with this webhook ID (Ruling 16). A push of a branch sets poll_now: the
// payload is only a trigger, the next poll asks the remote. Unknown ID or webhook off → ErrNotFound; wrong or missing
// signature → gitsrc.ErrSignature; more than 30 accepted pushes per minute → ErrWebhookRateLimited.
func (s *Service) Webhook(ctx context.Context, webhookID string, h http.Header, body []byte) (gitsrc.Push, error) {
	src, err := s.repo.SourceByWebhook(ctx, s.db(), webhookID)
	if err != nil {
		return gitsrc.Push{}, err
	}
	if src.WebhookSecret == "" {
		return gitsrc.Push{}, ErrNotFound
	}
	push, err := gitsrc.VerifyWebhook(h, body, src.WebhookSecret)
	if err != nil || push.Ping || push.Ignored {
		return push, err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	recent := s.hooks[src.ID][:0]
	for _, t := range s.hooks[src.ID] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= webhookLimit {
		s.hooks[src.ID] = recent
		return push, ErrWebhookRateLimited
	}
	s.hooks[src.ID] = append(recent, now)
	if err := s.requestPoll(ctx, src.ID, TriggerWebhook); err != nil {
		return push, err
	}
	return push, nil
}

// ---- workspaces and orphans ----

// cleanTarget is the sandbox target that empties dir as its owner: the app for app sources while the app exists
// (live), else the site build uid that owns dir.
func (s *Service) cleanTarget(ctx context.Context, src Source, dir string, live bool) (Target, error) {
	if src.TargetKind == TargetApp && live {
		t, err := s.targets.Resolve(ctx, TargetApp, src.TargetID)
		if err != nil {
			return Target{}, err
		}
		t.Kind = TargetApp
		return t, nil
	}
	uid := ownerOf(dir)
	if uid < apps.BuildUIDFirst || uid > apps.BuildUIDLast {
		return Target{}, fmt.Errorf("builds: %s belongs to uid %d, not to a site build uid", dir, uid)
	}
	return Target{Kind: TargetSite, ID: src.TargetID, UID: uid}, nil
}

// removeWorkspace empties src, home and tmp of a workspace (also those of the site preview workspace) as their
// owner and removes the folder (Ruling 7). Errors are logged; the hourly orphan sweep tries again.
func (s *Service) removeWorkspace(ctx context.Context, src Source, live bool) {
	if s.buildsDir == "" || src.ID == "" {
		return
	}
	root := filepath.Join(s.buildsDir, src.ID)
	if _, err := os.Lstat(root); err != nil {
		return
	}
	if s.sandbox != nil {
		for _, sub := range []string{"src", "home", "tmp", previewWorkspace + "/src", previewWorkspace + "/home", previewWorkspace + "/tmp"} {
			dir := filepath.Join(root, sub)
			if ownerOf(dir) < 0 || ownerOf(dir) == os.Getuid() {
				continue
			}
			// The preview folders of a site source belong to its preview build uid (cleanTarget by owner).
			t, err := s.cleanTarget(ctx, src, dir, live && !strings.HasPrefix(sub, previewWorkspace+"/"))
			if err == nil {
				var exit apps.Exit
				exit, err = s.sandbox.Run(ctx, t, sandbox.Spec{Mode: sandbox.ModeClean, Target: dir}, nil, discard{})
				if err == nil && exit.Code != 0 {
					err = fmt.Errorf("exit code %d", exit.Code)
				}
			}
			if err != nil {
				s.log.Warn("emptying a build workspace failed", "path", dir, "error", err)
			}
		}
	}
	if err := os.RemoveAll(root); err != nil {
		s.log.Warn("removing a build workspace failed (tried again hourly)", "path", root, "error", err)
	}
}

// heldBuildUIDs returns the site build uids that own a workspace folder in buildsDir (a preview build uid counts as
// its source's uid): a uid is free for a new source only after the workspace of its old source is removed.
func (s *Service) heldBuildUIDs() map[int]bool {
	held := map[int]bool{}
	if s.buildsDir == "" {
		return held
	}
	ents, _ := os.ReadDir(s.buildsDir)
	for _, e := range ents {
		if !e.IsDir() || e.Name() == ".tmp" || e.Name() == "logs" {
			continue
		}
		for _, sub := range []string{"src", "home", "tmp", previewWorkspace + "/src", previewWorkspace + "/home", previewWorkspace + "/tmp"} {
			uid := ownerOf(filepath.Join(s.buildsDir, e.Name(), sub))
			if uid > BuildUIDBase+MaxBuildSlots {
				uid -= PreviewBuildUIDOffset
			}
			if uid > BuildUIDBase && uid <= BuildUIDBase+MaxBuildSlots {
				held[uid] = true
			}
		}
	}
	return held
}

// cleanOrphans removes workspaces of sources that no longer exist and logs of builds that no longer exist.
func (s *Service) cleanOrphans(ctx context.Context) {
	if s.buildsDir == "" {
		return
	}
	list, err := s.repo.ListSources(ctx, s.db())
	if err != nil {
		s.log.Warn("listing git sources failed", "error", err)
		return
	}
	known := map[string]bool{}
	for _, src := range list {
		known[src.ID] = true
	}
	ents, _ := os.ReadDir(s.buildsDir)
	for _, e := range ents {
		name := e.Name()
		if !e.IsDir() || name == ".tmp" || name == "logs" || known[name] {
			continue
		}
		s.removeWorkspace(ctx, Source{ID: name, TargetKind: TargetSite}, false)
	}
	if s.logs == nil {
		return
	}
	logs, err := os.ReadDir(s.logs.dir)
	if err != nil || len(logs) == 0 {
		return
	}
	rows, err := s.db().QueryContext(ctx, s.st.Rebind("SELECT id FROM builds"))
	if err != nil {
		return
	}
	ids := map[string]bool{}
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids[id] = true
		}
	}
	rows.Close()
	var stale []string
	for _, e := range logs {
		if id, ok := strings.CutSuffix(e.Name(), ".log"); ok && !ids[id] {
			stale = append(stale, id)
		}
	}
	s.logs.Remove(stale...)
}

// housekeeping prunes old builds and their logs, deletes expired and vanished previews and removes orphan files.
func (s *Service) housekeeping(ctx context.Context) {
	ids, err := s.repo.PruneBuilds(ctx, s.db(), BuildsKeptPerSource)
	if err != nil {
		s.log.Warn("pruning builds failed", "error", err)
	}
	if s.logs != nil && len(ids) > 0 {
		s.logs.Remove(ids...)
	}
	s.expirePreviews(ctx)
	s.cleanOrphans(ctx)
	s.refreshStats(ctx)
}
