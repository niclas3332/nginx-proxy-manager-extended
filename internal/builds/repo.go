package builds

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	settingsKey = "builds.settings"
	pruneChunk  = 5000
)

// Repo stores git sources, branches and builds. Every method except the settings runs inside the caller's q.
// Secrets are sealed with AAD git_key:<id>, git_token:<id>, git_webhook:<id> and git_build_env:<id>.
type Repo struct {
	s   *store.Store
	box *secretbox.Box
	now func() time.Time
	// held (may be nil) returns the site build uids that still own files on disk; freeBuildUID skips them.
	held func() map[int]bool
}

func NewRepo(s *store.Store, box *secretbox.Box, now func() time.Time) *Repo {
	return &Repo{s: s, box: box, now: now}
}

func (r *Repo) stamp() time.Time { return time.UnixMilli(r.now().UnixMilli()).UTC() }

func newID() (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

// newWebhookID returns 16 random bytes as base64url (22 characters, Ruling 16).
func newWebhookID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func fromMillis(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func toMillis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (r *Repo) exec(ctx context.Context, q hosts.DBTX, query string, args ...any) (int64, error) {
	res, err := q.ExecContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

type scanner interface{ Scan(dest ...any) error }

// ---- sealing ----

func (r *Repo) seal(b []byte, aad string) (string, error) {
	if len(b) == 0 {
		return "", nil
	}
	return r.box.Seal(b, aad)
}

func (r *Repo) open(sealed, aad string) ([]byte, error) {
	if sealed == "" {
		return nil, nil
	}
	return r.box.Open(sealed, aad)
}

type sealedSource struct{ key, token, webhook, env string }

func (r *Repo) sealSource(id string, src *Source) (sealedSource, error) {
	var (
		out sealedSource
		err error
	)
	if out.key, err = r.seal(src.SSHSeed, "git_key:"+id); err != nil {
		return out, err
	}
	if out.token, err = r.seal([]byte(src.Token), "git_token:"+id); err != nil {
		return out, err
	}
	if out.webhook, err = r.seal([]byte(src.WebhookSecret), "git_webhook:"+id); err != nil {
		return out, err
	}
	if len(src.BuildEnv) > 0 {
		b, err := json.Marshal(src.BuildEnv)
		if err != nil {
			return out, err
		}
		if out.env, err = r.seal(b, "git_build_env:"+id); err != nil {
			return out, err
		}
	}
	return out, nil
}

// ---- sources ----

const sourceCols = "id, target_kind, target_id, enabled, repo_url, auth_kind, ssh_key_sealed, ssh_public, token_username, " +
	"token_sealed, host_key, branch, auto_deploy, auto_install_runtime, poll_interval_seconds, webhook_id, " +
	"webhook_secret_sealed, build_json, build_env_sealed, previews_json, build_uid, next_number, next_poll_at, poll_now, " +
	"poll_failures, last_poll_at, last_poll_error, created_at, updated_at, submodules, lfs"

func (r *Repo) scanSource(sc scanner) (Source, error) {
	var (
		s                                      Source
		kind, keySeal, tokSeal, hookSeal       string
		buildJSON, envSeal, previewsJSON       string
		enabled, autoDeploy, autoRuntime, pnow int
		submodules, lfs                        int
		nextPoll, lastPoll, cre, upd           int64
	)
	if err := sc.Scan(&s.ID, &kind, &s.TargetID, &enabled, &s.RepoURL, &s.AuthKind, &keySeal, &s.SSHPublic, &s.TokenUsername,
		&tokSeal, &s.HostKey, &s.Branch, &autoDeploy, &autoRuntime, &s.PollIntervalSeconds, &s.WebhookID,
		&hookSeal, &buildJSON, &envSeal, &previewsJSON, &s.BuildUID, &s.NextNumber, &nextPoll, &pnow,
		&s.PollFailures, &lastPoll, &s.LastPollError, &cre, &upd, &submodules, &lfs); err != nil {
		return Source{}, err
	}
	s.TargetKind, s.Enabled, s.AutoDeploy, s.AutoInstallRuntime, s.PollNow = TargetKind(kind), enabled == 1, autoDeploy == 1, autoRuntime == 1, pnow == 1
	s.Submodules, s.LFS = submodules == 1, lfs == 1
	s.NextPollAt, s.LastPollAt, s.CreatedAt, s.UpdatedAt = fromMillis(nextPoll), fromMillis(lastPoll), fromMillis(cre), fromMillis(upd)
	fail := func(what string, err error) (Source, error) {
		return Source{}, fmt.Errorf("git source %s %s: %w", s.ID, what, err)
	}
	var err error
	if s.SSHSeed, err = r.open(keySeal, "git_key:"+s.ID); err != nil {
		return fail("key", err)
	}
	tok, err := r.open(tokSeal, "git_token:"+s.ID)
	if err != nil {
		return fail("token", err)
	}
	hook, err := r.open(hookSeal, "git_webhook:"+s.ID)
	if err != nil {
		return fail("webhook secret", err)
	}
	s.Token, s.WebhookSecret = string(tok), string(hook)
	env, err := r.open(envSeal, "git_build_env:"+s.ID)
	if err != nil {
		return fail("build env", err)
	}
	if env != nil {
		if err := json.Unmarshal(env, &s.BuildEnv); err != nil {
			return fail("build env", err)
		}
	}
	if err := json.Unmarshal([]byte(buildJSON), &s.Build); err != nil {
		return fail("build", err)
	}
	if err := json.Unmarshal([]byte(previewsJSON), &s.Previews); err != nil {
		return fail("previews", err)
	}
	return s, nil
}

// freeBuildUID returns BuildUIDBase + the smallest slot no source uses and r.held does not hold (a workspace of a
// removed source that still exists on disk keeps its uid until it is removed).
func (r *Repo) freeBuildUID(ctx context.Context, q hosts.DBTX) (int, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT build_uid FROM git_sources WHERE build_uid > 0"))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	used := map[int]bool{}
	for rows.Next() {
		var u int
		if err := rows.Scan(&u); err != nil {
			return 0, err
		}
		used[u] = true
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if r.held != nil {
		for u := range r.held() {
			used[u] = true
		}
	}
	uid := BuildUIDBase + 1
	for used[uid] {
		uid++
	}
	if uid > BuildUIDBase+MaxBuildSlots {
		return 0, invalid("target_id", "no free build uid slot")
	}
	return uid, nil
}

// InsertSource sets ID, WebhookID, BuildUID (site sources: BuildUIDBase + the smallest free slot; app sources: 0),
// NextNumber (1), CreatedAt and UpdatedAt. A second source for the same target gives ErrSourceExists. The uid
// pick is not atomic: callers serialize inserts (the builds service mutex).
func (r *Repo) InsertSource(ctx context.Context, q hosts.DBTX, src *Source) error {
	uid := 0
	if src.TargetKind == TargetSite {
		var err error
		if uid, err = r.freeBuildUID(ctx, q); err != nil {
			return err
		}
	}
	id, err := newID()
	if err != nil {
		return err
	}
	hook, err := newWebhookID()
	if err != nil {
		return err
	}
	sealed, err := r.sealSource(id, src)
	if err != nil {
		return err
	}
	buildJSON, err := json.Marshal(src.Build)
	if err != nil {
		return err
	}
	previewsJSON, err := json.Marshal(src.Previews)
	if err != nil {
		return err
	}
	now := r.stamp()
	_, err = r.exec(ctx, q, "INSERT INTO git_sources ("+sourceCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		id, string(src.TargetKind), src.TargetID, boolInt(src.Enabled), src.RepoURL, src.AuthKind, sealed.key, src.SSHPublic, src.TokenUsername,
		sealed.token, src.HostKey, src.Branch, boolInt(src.AutoDeploy), boolInt(src.AutoInstallRuntime), src.PollIntervalSeconds, hook,
		sealed.webhook, string(buildJSON), sealed.env, string(previewsJSON), uid, 1, toMillis(src.NextPollAt), boolInt(src.PollNow),
		src.PollFailures, toMillis(src.LastPollAt), src.LastPollError, now.UnixMilli(), now.UnixMilli(), boolInt(src.Submodules), boolInt(src.LFS))
	if store.IsUniqueViolation(err) {
		return ErrSourceExists
	}
	if err != nil {
		return err
	}
	src.ID, src.WebhookID, src.BuildUID, src.NextNumber, src.CreatedAt, src.UpdatedAt = id, hook, uid, 1, now, now
	return nil
}

// UpdateSource writes the settings, credentials, host key, next_poll_at and poll_now of src and sets UpdatedAt.
// The target, webhook ID, build uid and next_number never change here; poll results go through SetPollResult.
func (r *Repo) UpdateSource(ctx context.Context, q hosts.DBTX, src *Source) error {
	sealed, err := r.sealSource(src.ID, src)
	if err != nil {
		return err
	}
	buildJSON, err := json.Marshal(src.Build)
	if err != nil {
		return err
	}
	previewsJSON, err := json.Marshal(src.Previews)
	if err != nil {
		return err
	}
	now := r.stamp()
	n, err := r.exec(ctx, q, "UPDATE git_sources SET enabled = ?, repo_url = ?, auth_kind = ?, ssh_key_sealed = ?, ssh_public = ?, "+
		"token_username = ?, token_sealed = ?, host_key = ?, branch = ?, auto_deploy = ?, auto_install_runtime = ?, "+
		"poll_interval_seconds = ?, webhook_secret_sealed = ?, build_json = ?, build_env_sealed = ?, previews_json = ?, "+
		"next_poll_at = ?, poll_now = ?, submodules = ?, lfs = ?, updated_at = ? WHERE id = ?",
		boolInt(src.Enabled), src.RepoURL, src.AuthKind, sealed.key, src.SSHPublic,
		src.TokenUsername, sealed.token, src.HostKey, src.Branch, boolInt(src.AutoDeploy), boolInt(src.AutoInstallRuntime),
		src.PollIntervalSeconds, sealed.webhook, string(buildJSON), sealed.env, string(previewsJSON),
		toMillis(src.NextPollAt), boolInt(src.PollNow), boolInt(src.Submodules), boolInt(src.LFS), now.UnixMilli(), src.ID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	src.UpdatedAt = now
	return nil
}

func (r *Repo) getSource(ctx context.Context, q hosts.DBTX, where string, args ...any) (Source, error) {
	s, err := r.scanSource(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+sourceCols+" FROM git_sources WHERE "+where), args...))
	if errors.Is(err, sql.ErrNoRows) {
		return Source{}, ErrNotFound
	}
	return s, err
}

// GetSource finds a source by ID. A ref that is not a UUID gives ErrNotFound without a query.
func (r *Repo) GetSource(ctx context.Context, q hosts.DBTX, id string) (Source, error) {
	if _, err := uuid.Parse(id); err != nil {
		return Source{}, ErrNotFound
	}
	return r.getSource(ctx, q, "id = ?", id)
}

// SourceByTarget finds the source of a site or app (target ID, not name).
func (r *Repo) SourceByTarget(ctx context.Context, q hosts.DBTX, kind TargetKind, id string) (Source, error) {
	return r.getSource(ctx, q, "target_kind = ? AND target_id = ?", string(kind), id)
}

// SourceByWebhook finds the source with this webhook ID (also when its webhook is off: the caller checks
// WebhookSecret).
func (r *Repo) SourceByWebhook(ctx context.Context, q hosts.DBTX, webhookID string) (Source, error) {
	if webhookID == "" {
		return Source{}, ErrNotFound
	}
	return r.getSource(ctx, q, "webhook_id = ?", webhookID)
}

func (r *Repo) listSources(ctx context.Context, q hosts.DBTX, where string, args ...any) ([]Source, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+sourceCols+" FROM git_sources"+where+" ORDER BY created_at, id"), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Source
	for rows.Next() {
		s, err := r.scanSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListSources lists every source, oldest first.
func (r *Repo) ListSources(ctx context.Context, q hosts.DBTX) ([]Source, error) {
	return r.listSources(ctx, q, "")
}

// DueSources lists the enabled sources that should be polled now: poll_now set, or polling on and next_poll_at
// reached.
func (r *Repo) DueSources(ctx context.Context, q hosts.DBTX, now time.Time) ([]Source, error) {
	return r.listSources(ctx, q, " WHERE enabled = 1 AND (poll_now = 1 OR (poll_interval_seconds > 0 AND next_poll_at <= ?))", now.UnixMilli())
}

// DeleteSource removes a source; its branches and builds go with it (foreign key cascade).
func (r *Repo) DeleteSource(ctx context.Context, q hosts.DBTX, id string) error {
	n, err := r.exec(ctx, q, "DELETE FROM git_sources WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteSourcesOfTarget removes the source of a site or app, if any (branches and builds cascade).
func (r *Repo) DeleteSourcesOfTarget(ctx context.Context, q hosts.DBTX, kind TargetKind, id string) error {
	_, err := r.exec(ctx, q, "DELETE FROM git_sources WHERE target_kind = ? AND target_id = ?", string(kind), id)
	return err
}

// SetPollResult stores the outcome of a poll: next_poll_at, poll_failures, last_poll_error, last_poll_at = now and
// poll_now cleared.
func (r *Repo) SetPollResult(ctx context.Context, q hosts.DBTX, id string, next time.Time, failures int, errText string) error {
	n, err := r.exec(ctx, q, "UPDATE git_sources SET next_poll_at = ?, poll_failures = ?, last_poll_error = ?, last_poll_at = ?, poll_now = 0 WHERE id = ?",
		toMillis(next), failures, errText, r.stamp().UnixMilli(), id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- branches ----

const branchCols = "source_id, branch, head_sha, built_sha, preview_slug, status, seen_at, updated_at"

// Branches lists the branches of a source by name.
func (r *Repo) Branches(ctx context.Context, q hosts.DBTX, sourceID string) ([]Branch, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+branchCols+" FROM git_branches WHERE source_id = ? ORDER BY branch"), sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Branch
	for rows.Next() {
		var (
			b        Branch
			seen, up int64
		)
		if err := rows.Scan(&b.SourceID, &b.Name, &b.HeadSHA, &b.BuiltSHA, &b.PreviewSlug, &b.Status, &seen, &up); err != nil {
			return nil, err
		}
		b.SeenAt, b.UpdatedAt = fromMillis(seen), fromMillis(up)
		out = append(out, b)
	}
	return out, rows.Err()
}

// PutBranch inserts or replaces a branch row and sets UpdatedAt.
func (r *Repo) PutBranch(ctx context.Context, q hosts.DBTX, b *Branch) error {
	now := r.stamp()
	_, err := r.exec(ctx, q, "INSERT INTO git_branches ("+branchCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?) "+
		"ON CONFLICT (source_id, branch) DO UPDATE SET head_sha = excluded.head_sha, built_sha = excluded.built_sha, "+
		"preview_slug = excluded.preview_slug, status = excluded.status, seen_at = excluded.seen_at, updated_at = excluded.updated_at",
		b.SourceID, b.Name, b.HeadSHA, b.BuiltSHA, b.PreviewSlug, b.Status, toMillis(b.SeenAt), now.UnixMilli())
	if err != nil {
		return err
	}
	b.UpdatedAt = now
	return nil
}

// DeleteBranch removes a branch row (no error when it is missing).
func (r *Repo) DeleteBranch(ctx context.Context, q hosts.DBTX, sourceID, name string) error {
	_, err := r.exec(ctx, q, "DELETE FROM git_branches WHERE source_id = ? AND branch = ?", sourceID, name)
	return err
}

// ---- builds ----

const buildCols = "id, source_id, target_kind, target_id, number, branch, preview_slug, commit_sha, commit_subject, " +
	"commit_author, commit_time, trigger, status, stage, error, plan_json, version_id, log_bytes, created_by, " +
	"queued_at, started_at, finished_at"

func scanBuild(sc scanner) (Build, error) {
	var (
		b                      Build
		kind, status, stage    string
		plan                   string
		ct, queued, start, fin int64
	)
	if err := sc.Scan(&b.ID, &b.SourceID, &kind, &b.TargetID, &b.Number, &b.Branch, &b.PreviewSlug, &b.Commit.SHA, &b.Commit.Subject,
		&b.Commit.Author, &ct, &b.Trigger, &status, &stage, &b.Error, &plan, &b.VersionID, &b.LogBytes, &b.CreatedBy,
		&queued, &start, &fin); err != nil {
		return Build{}, err
	}
	b.TargetKind, b.Status, b.Stage = TargetKind(kind), Status(status), Stage(stage)
	b.Commit.Time, b.QueuedAt, b.StartedAt, b.FinishedAt = fromMillis(ct), fromMillis(queued), fromMillis(start), fromMillis(fin)
	if plan != "" {
		b.Plan = &Plan{}
		if err := json.Unmarshal([]byte(plan), b.Plan); err != nil {
			return Build{}, fmt.Errorf("build %s plan: %w", b.ID, err)
		}
	}
	return b, nil
}

func planJSON(p *Plan) (string, error) {
	if p == nil {
		return "", nil
	}
	b, err := json.Marshal(p)
	return string(b), err
}

// InsertBuild takes the source's next_number and stores the build. It sets ID (when empty), Number, TargetKind,
// TargetID (from the source) and QueuedAt (when zero). A missing source gives ErrNotFound.
func (r *Repo) InsertBuild(ctx context.Context, q hosts.DBTX, b *Build) error {
	var (
		number   int
		kind, id string
	)
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT next_number, target_kind, target_id FROM git_sources WHERE id = ?"), b.SourceID).Scan(&number, &kind, &id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if b.ID == "" {
		if b.ID, err = newID(); err != nil {
			return err
		}
	}
	if b.QueuedAt.IsZero() {
		b.QueuedAt = r.stamp()
	}
	plan, err := planJSON(b.Plan)
	if err != nil {
		return err
	}
	b.Number, b.TargetKind, b.TargetID = number, TargetKind(kind), id
	if _, err := r.exec(ctx, q, "INSERT INTO builds ("+buildCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		b.ID, b.SourceID, kind, id, number, b.Branch, b.PreviewSlug, b.Commit.SHA, b.Commit.Subject,
		b.Commit.Author, toMillis(b.Commit.Time), b.Trigger, string(b.Status), string(b.Stage), b.Error, plan, b.VersionID, b.LogBytes, b.CreatedBy,
		toMillis(b.QueuedAt), toMillis(b.StartedAt), toMillis(b.FinishedAt)); err != nil {
		return err
	}
	_, err = r.exec(ctx, q, "UPDATE git_sources SET next_number = ? WHERE id = ?", number+1, b.SourceID)
	return err
}

// UpdateBuild writes the commit, status, stage, error, plan, version ID, log size and the start/finish times.
func (r *Repo) UpdateBuild(ctx context.Context, q hosts.DBTX, b Build) error {
	plan, err := planJSON(b.Plan)
	if err != nil {
		return err
	}
	n, err := r.exec(ctx, q, "UPDATE builds SET commit_sha = ?, commit_subject = ?, commit_author = ?, commit_time = ?, status = ?, stage = ?, "+
		"error = ?, plan_json = ?, version_id = ?, log_bytes = ?, started_at = ?, finished_at = ? WHERE id = ?",
		b.Commit.SHA, b.Commit.Subject, b.Commit.Author, toMillis(b.Commit.Time), string(b.Status), string(b.Stage),
		b.Error, plan, b.VersionID, b.LogBytes, toMillis(b.StartedAt), toMillis(b.FinishedAt), b.ID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrBuildNotFound
	}
	return nil
}

// GetBuild finds a build by ID. A ref that is not a UUID gives ErrBuildNotFound without a query.
func (r *Repo) GetBuild(ctx context.Context, q hosts.DBTX, id string) (Build, error) {
	if _, err := uuid.Parse(id); err != nil {
		return Build{}, ErrBuildNotFound
	}
	b, err := scanBuild(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+buildCols+" FROM builds WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return Build{}, ErrBuildNotFound
	}
	return b, err
}

// BuildFilter selects builds for ListBuilds. Empty fields do not filter; Limit ≤ 0 means 50 (max 200). Cursor is
// the next cursor of the previous page.
type BuildFilter struct {
	SourceID, TargetID string
	TargetKind         TargetKind
	Status             Status
	Limit              int
	Cursor             string
}

func (r *Repo) queryBuilds(ctx context.Context, q hosts.DBTX, query string, args ...any) ([]Build, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Build
	for rows.Next() {
		b, err := scanBuild(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ListBuilds lists builds newest first (UUIDv7 IDs are time ordered). The next cursor is the last ID of a full
// page, "" otherwise.
func (r *Repo) ListBuilds(ctx context.Context, q hosts.DBTX, f BuildFilter) ([]Build, string, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 200)
	var (
		where []string
		args  []any
	)
	add := func(cond string, v any) {
		where = append(where, cond)
		args = append(args, v)
	}
	if f.SourceID != "" {
		add("source_id = ?", f.SourceID)
	}
	if f.TargetKind != "" {
		add("target_kind = ?", string(f.TargetKind))
	}
	if f.TargetID != "" {
		add("target_id = ?", f.TargetID)
	}
	if f.Status != "" {
		add("status = ?", string(f.Status))
	}
	if f.Cursor != "" {
		add("id < ?", f.Cursor)
	}
	query := "SELECT " + buildCols + " FROM builds"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit)
	out, err := r.queryBuilds(ctx, q, query+" ORDER BY id DESC LIMIT ?", args...)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) == limit {
		next = out[len(out)-1].ID
	}
	return out, next, nil
}

// BuildsByStatus lists the builds with one of the statuses in queue order (oldest queued_at first).
func (r *Repo) BuildsByStatus(ctx context.Context, q hosts.DBTX, statuses ...Status) ([]Build, error) {
	if len(statuses) == 0 {
		return nil, nil
	}
	args := make([]any, len(statuses))
	for i, s := range statuses {
		args[i] = string(s)
	}
	marks := strings.TrimSuffix(strings.Repeat("?, ", len(statuses)), ", ")
	return r.queryBuilds(ctx, q, "SELECT "+buildCols+" FROM builds WHERE status IN ("+marks+") ORDER BY queued_at, id", args...)
}

// CountInterrupted counts the earlier builds of b's source, branch and commit that a restart interrupted (status
// failed, error starting with interruptedText).
func (r *Repo) CountInterrupted(ctx context.Context, q hosts.DBTX, b Build) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT COUNT(*) FROM builds WHERE source_id = ? AND branch = ? AND commit_sha = ? AND status = ? "+
		"AND error LIKE ? AND id <> ?"), b.SourceID, b.Branch, b.Commit.SHA, string(StatusFailed), interruptedText+"%", b.ID).Scan(&n)
	return n, err
}

// PruneBuilds deletes, per source, every build older than the newest keep builds (by number), except queued and
// running ones, in chunks of 5000 rows. It returns the removed IDs (their log files are the caller's).
func (r *Repo) PruneBuilds(ctx context.Context, q hosts.DBTX, keep int) ([]string, error) {
	var removed []string
	for {
		rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT id FROM (SELECT id, status, ROW_NUMBER() OVER (PARTITION BY source_id ORDER BY number DESC) AS rn FROM builds) ranked "+
			"WHERE rn > ? AND status NOT IN (?, ?) LIMIT ?"), keep, string(StatusQueued), string(StatusRunning), pruneChunk)
		if err != nil {
			return removed, err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return removed, err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return removed, err
		}
		if len(ids) == 0 {
			return removed, nil
		}
		for start := 0; start < len(ids); start += 500 {
			part := ids[start:min(start+500, len(ids))]
			args := make([]any, len(part))
			for i, id := range part {
				args[i] = id
			}
			marks := strings.TrimSuffix(strings.Repeat("?, ", len(part)), ", ")
			if _, err := r.exec(ctx, q, "DELETE FROM builds WHERE id IN ("+marks+")", args...); err != nil {
				return removed, err
			}
			removed = append(removed, part...)
		}
		if len(ids) < pruneChunk {
			return removed, nil
		}
	}
}

// ---- settings ----

// LoadSettings returns the stored settings; a missing key gives DefaultSettings.
func (r *Repo) LoadSettings(ctx context.Context) (Settings, error) {
	v, ok, err := r.s.KVGet(ctx, settingsKey)
	if err != nil {
		return Settings{}, err
	}
	st := DefaultSettings()
	if !ok {
		return st, nil
	}
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		return Settings{}, fmt.Errorf("builds settings: %w", err)
	}
	return st, nil
}

func (r *Repo) SaveSettings(ctx context.Context, st Settings) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return r.s.KVSet(ctx, settingsKey, string(b))
}
