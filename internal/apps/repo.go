package apps

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	settingsKey = "apps.settings"
	pruneChunk  = 5000
)

// Repo stores apps, their versions and minute metrics. Every method except PruneMetrics and the settings runs
// inside the caller's q. The runtimes table belongs to internal/runtimes.
type Repo struct {
	s   *store.Store
	box *secretbox.Box
	now func() time.Time

	// held reports uids whose slot has no row but must not be picked yet: their processes or files are not gone
	// (set once by the apps service; nil = none).
	held func(uid int) bool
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

func (r *Repo) exec(ctx context.Context, q hosts.DBTX, query string, args ...any) (int64, error) {
	res, err := q.ExecContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

type scanner interface{ Scan(dest ...any) error }

func envAAD(id string) string { return "app_env:" + id }

// sealEnv seals the whole list with AAD app_env:<id>; an empty list is stored as ”.
func (r *Repo) sealEnv(id string, env []EnvVar) (string, error) {
	if len(env) == 0 {
		return "", nil
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return r.box.Seal(b, envAAD(id))
}

func (r *Repo) openEnv(id, sealed string) ([]EnvVar, error) {
	if sealed == "" {
		return nil, nil
	}
	b, err := r.box.Open(sealed, envAAD(id))
	if err != nil {
		return nil, fmt.Errorf("app %s env: %w", id, err)
	}
	var env []EnvVar
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, fmt.Errorf("app %s env: %w", id, err)
	}
	return env, nil
}

// ---- apps ----

const appCols = "id, name, uid, runtime_kind, runtime_version, config_json, env_sealed, port, desired_state, stop_reason, " +
	"active_version_id, previous_version_id, next_number, disk_bytes, created_at, updated_at"

func (r *Repo) scanApp(sc scanner) (App, error) {
	var (
		a                  App
		kind, cfg, envSeal string
		cre, upd           int64
	)
	if err := sc.Scan(&a.ID, &a.Name, &a.UID, &kind, &a.RuntimeVersion, &cfg, &envSeal, &a.Port, &a.DesiredState, &a.StopReason,
		&a.ActiveVersionID, &a.PreviousVersionID, &a.NextNumber, &a.DiskBytes, &cre, &upd); err != nil {
		return App{}, err
	}
	a.Runtime, a.CreatedAt, a.UpdatedAt = RuntimeKind(kind), fromMillis(cre), fromMillis(upd)
	if err := json.Unmarshal([]byte(cfg), &a.Config); err != nil {
		return App{}, fmt.Errorf("app %s config: %w", a.ID, err)
	}
	env, err := r.openEnv(a.ID, envSeal)
	if err != nil {
		return App{}, err
	}
	a.Env = env
	return a, nil
}

// freeUID returns UIDBase + the smallest slot used neither by an app nor by an app preview (every preview runs as
// its own uid, Ruling P14-U) nor held (a deleted app or preview whose processes or files are not gone yet). Apps and previews together are limited to MaxApps; field names the input that the
// *hosts.ValidationError points at. The pick is not atomic: callers serialize (the apps service mutex).
func (r *Repo) freeUID(ctx context.Context, q hosts.DBTX, field string) (int, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT uid FROM apps UNION ALL SELECT uid FROM app_previews ORDER BY uid"))
	if err != nil {
		return 0, err
	}
	var used []int
	for rows.Next() {
		var uid int
		if err := rows.Scan(&uid); err != nil {
			rows.Close()
			return 0, err
		}
		used = append(used, uid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(used) >= MaxApps {
		return 0, &hosts.ValidationError{Field: field, Reason: fmt.Sprintf("at most %d apps and app previews can exist together; delete one first", MaxApps)}
	}
	taken := make(map[int]bool, len(used))
	for _, u := range used {
		taken[u] = true
	}
	uid := UIDBase + 1
	for uid <= UIDBase+maxSlot && (taken[uid] || (r.held != nil && r.held(uid))) {
		uid++
	}
	if uid > UIDBase+maxSlot {
		return 0, &hosts.ValidationError{Field: field, Reason: "no free app uid slot"}
	}
	return uid, nil
}

// Insert sets ID, UID (UIDBase + the smallest slot free across apps and previews), NextNumber (1), CreatedAt and
// UpdatedAt; an empty DesiredState becomes "stopped". A taken name gives ErrNameTaken, a 201st app or preview a
// *hosts.ValidationError. Callers serialize inserts (the apps service mutex), so two inserts never pick the same slot.
func (r *Repo) Insert(ctx context.Context, q hosts.DBTX, a *App) error {
	uid, err := r.freeUID(ctx, q, "name")
	if err != nil {
		return err
	}
	id, err := newID()
	if err != nil {
		return err
	}
	cfg, err := json.Marshal(a.Config)
	if err != nil {
		return err
	}
	env, err := r.sealEnv(id, a.Env)
	if err != nil {
		return err
	}
	if a.DesiredState == "" {
		a.DesiredState = "stopped"
	}
	now := r.stamp()
	_, err = r.exec(ctx, q, "INSERT INTO apps ("+appCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		id, a.Name, uid, string(a.Runtime), a.RuntimeVersion, string(cfg), env, a.Port, a.DesiredState, a.StopReason,
		a.ActiveVersionID, a.PreviousVersionID, 1, a.DiskBytes, now.UnixMilli(), now.UnixMilli())
	if store.IsUniqueViolation(err) {
		return ErrNameTaken
	}
	if err != nil {
		return err
	}
	a.ID, a.UID, a.NextNumber, a.CreatedAt, a.UpdatedAt = id, uid, 1, now, now
	return nil
}

// Update writes name, runtime, config, env and disk_bytes. The port goes through SetPort, desired state and stop
// reason through SetDesired, the version IDs through SetActive, next_number through InsertVersion.
func (r *Repo) Update(ctx context.Context, q hosts.DBTX, a App) error {
	cfg, err := json.Marshal(a.Config)
	if err != nil {
		return err
	}
	env, err := r.sealEnv(a.ID, a.Env)
	if err != nil {
		return err
	}
	n, err := r.exec(ctx, q, "UPDATE apps SET name = ?, runtime_kind = ?, runtime_version = ?, config_json = ?, env_sealed = ?, disk_bytes = ?, updated_at = ? WHERE id = ?",
		a.Name, string(a.Runtime), a.RuntimeVersion, string(cfg), env, a.DiskBytes, r.stamp().UnixMilli(), a.ID)
	if store.IsUniqueViolation(err) {
		return ErrNameTaken
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repo) getApp(ctx context.Context, q hosts.DBTX, col, val string) (App, error) {
	a, err := r.scanApp(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+appCols+" FROM apps WHERE "+col+" = ?"), val))
	if errors.Is(err, sql.ErrNoRows) {
		return App{}, ErrNotFound
	}
	return a, err
}

// Get finds an app by ID. A ref that is not a UUID gives ErrNotFound without a query.
func (r *Repo) Get(ctx context.Context, q hosts.DBTX, id string) (App, error) {
	if _, err := uuid.Parse(id); err != nil {
		return App{}, ErrNotFound
	}
	return r.getApp(ctx, q, "id", id)
}

// GetByName finds an app by name. A ref that is not a valid name gives ErrNotFound without a query.
func (r *Repo) GetByName(ctx context.Context, q hosts.DBTX, name string) (App, error) {
	if sites.ValidateName(name) != nil {
		return App{}, ErrNotFound
	}
	return r.getApp(ctx, q, "name", name)
}

func (r *Repo) List(ctx context.Context, q hosts.DBTX) ([]App, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+appCols+" FROM apps ORDER BY name"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []App
	for rows.Next() {
		a, err := r.scanApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Delete removes the app; its versions and metrics go with it (foreign key cascade).
func (r *Repo) Delete(ctx context.Context, q hosts.DBTX, id string) error {
	n, err := r.exec(ctx, q, "DELETE FROM apps WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetPort stores the instance port (0 keeps the stored one); with clearStopReason also an empty stop reason (a
// deploy ends a guard stop). It writes no other column, so it never overwrites a desired state stored meanwhile.
// Like SetDesired it does not change updated_at (that stamps changes of the app definition, not of its processes).
func (r *Repo) SetPort(ctx context.Context, q hosts.DBTX, id string, port int, clearStopReason bool) error {
	switch {
	case port != 0 && clearStopReason:
		return r.runtimeUpdate(ctx, q, "UPDATE apps SET port = ?, stop_reason = '' WHERE id = ?", port, id)
	case port != 0:
		return r.runtimeUpdate(ctx, q, "UPDATE apps SET port = ? WHERE id = ?", port, id)
	case clearStopReason:
		return r.runtimeUpdate(ctx, q, "UPDATE apps SET stop_reason = '' WHERE id = ?", id)
	}
	return nil
}

// SetDesired stores the desired state and stop reason (never the port).
func (r *Repo) SetDesired(ctx context.Context, q hosts.DBTX, id, desired, stopReason string) error {
	return r.runtimeUpdate(ctx, q, "UPDATE apps SET desired_state = ?, stop_reason = ? WHERE id = ?", desired, stopReason, id)
}

// SetStopReason stores only the stop reason (the memory guard; the desired state stays as stored), and only while
// the app is desired running without a stop reason: false when the owner stopped it meanwhile (nothing written).
func (r *Repo) SetStopReason(ctx context.Context, q hosts.DBTX, id, stopReason string) (bool, error) {
	n, err := r.exec(ctx, q, "UPDATE apps SET stop_reason = ? WHERE id = ? AND desired_state = ? AND stop_reason = ''",
		stopReason, id, DesiredRunning)
	return n > 0, err
}

func (r *Repo) runtimeUpdate(ctx context.Context, q hosts.DBTX, query string, args ...any) error {
	n, err := r.exec(ctx, q, query, args...)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetActive stores the active and previous version IDs (” = none) and stamps the new active version's activated_at.
func (r *Repo) SetActive(ctx context.Context, q hosts.DBTX, id, active, previous string, at time.Time) error {
	n, err := r.exec(ctx, q, "UPDATE apps SET active_version_id = ?, previous_version_id = ?, updated_at = ? WHERE id = ?",
		active, previous, r.stamp().UnixMilli(), id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if active == "" {
		return nil
	}
	n, err = r.exec(ctx, q, "UPDATE app_versions SET activated_at = ? WHERE id = ? AND app_id = ?", at.UnixMilli(), active, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrVersionNotFound
	}
	return nil
}

// ---- versions ----

const versionCols = "id, app_id, number, source, source_ref, label, status, stage, error, files, size_bytes, archive_sha256, " +
	"build_started_at, build_finished_at, created_by, created_at, activated_at, preview_slug"

func scanVersion(sc scanner) (Version, error) {
	var (
		v                      Version
		src                    string
		bStart, bEnd, cre, act int64
	)
	if err := sc.Scan(&v.ID, &v.AppID, &v.Number, &src, &v.SourceRef, &v.Label, &v.Status, &v.Stage, &v.Error, &v.Files, &v.SizeBytes, &v.SHA256,
		&bStart, &bEnd, &v.CreatedBy, &cre, &act, &v.PreviewSlug); err != nil {
		return Version{}, err
	}
	v.Source = sites.Source(src)
	v.BuildStartedAt, v.BuildFinishedAt, v.CreatedAt, v.ActivatedAt = fromMillis(bStart), fromMillis(bEnd), fromMillis(cre), fromMillis(act)
	return v, nil
}

// InsertVersion takes the app's next number (and increments it) in the caller's transaction.
// It sets Number and CreatedAt, and ID when it is empty (a deploy names the version directory before the insert).
func (r *Repo) InsertVersion(ctx context.Context, q hosts.DBTX, v *Version) error {
	var number int
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT next_number FROM apps WHERE id = ?"), v.AppID).Scan(&number)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if v.ID == "" {
		if v.ID, err = newID(); err != nil {
			return err
		}
	}
	now := r.stamp()
	v.Number, v.CreatedAt = number, now
	if _, err := r.exec(ctx, q, "INSERT INTO app_versions ("+versionCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		v.ID, v.AppID, v.Number, string(v.Source), v.SourceRef, v.Label, v.Status, v.Stage, v.Error, v.Files, v.SizeBytes, v.SHA256,
		toMillis(v.BuildStartedAt), toMillis(v.BuildFinishedAt), v.CreatedBy, now.UnixMilli(), toMillis(v.ActivatedAt), v.PreviewSlug); err != nil {
		return err
	}
	_, err = r.exec(ctx, q, "UPDATE apps SET next_number = ?, updated_at = ? WHERE id = ?", number+1, now.UnixMilli(), v.AppID)
	return err
}

// UpdateVersion writes the fields a deploy and a build change: label, status, stage, error, files, size,
// sha256 and the build times. activated_at goes through SetActive.
func (r *Repo) UpdateVersion(ctx context.Context, q hosts.DBTX, v Version) error {
	n, err := r.exec(ctx, q, "UPDATE app_versions SET label = ?, status = ?, stage = ?, error = ?, files = ?, size_bytes = ?, archive_sha256 = ?, "+
		"build_started_at = ?, build_finished_at = ? WHERE id = ? AND app_id = ?",
		v.Label, v.Status, v.Stage, v.Error, v.Files, v.SizeBytes, v.SHA256, toMillis(v.BuildStartedAt), toMillis(v.BuildFinishedAt), v.ID, v.AppID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrVersionNotFound
	}
	return nil
}

// Versions lists an app's versions, newest number first.
func (r *Repo) Versions(ctx context.Context, q hosts.DBTX, appID string) ([]Version, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+versionCols+" FROM app_versions WHERE app_id = ? ORDER BY number DESC"), appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Version
	for rows.Next() {
		v, err := scanVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Version finds one version of an app by its ID or its decimal number (1 to the int32 maximum). Any other ref
// gives ErrVersionNotFound without a query (Postgres would fail on an out-of-range number, NUL or invalid UTF-8).
func (r *Repo) Version(ctx context.Context, q hosts.DBTX, appID, ref string) (Version, error) {
	query, arg := "SELECT "+versionCols+" FROM app_versions WHERE app_id = ? AND id = ?", any(ref)
	if n, err := strconv.ParseInt(ref, 10, 32); err == nil {
		if n < 1 {
			return Version{}, ErrVersionNotFound
		}
		query, arg = "SELECT "+versionCols+" FROM app_versions WHERE app_id = ? AND number = ?", n
	} else if _, err := uuid.Parse(ref); err != nil {
		return Version{}, ErrVersionNotFound
	}
	v, err := scanVersion(q.QueryRowContext(ctx, r.s.Rebind(query), appID, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return Version{}, ErrVersionNotFound
	}
	return v, err
}

// ClearPreviewSlug turns a preview version into a regular one (it was activated: keep-N counts it from now on).
func (r *Repo) ClearPreviewSlug(ctx context.Context, q hosts.DBTX, versionID string) error {
	_, err := r.exec(ctx, q, "UPDATE app_versions SET preview_slug = '' WHERE id = ?", versionID)
	return err
}

func (r *Repo) DeleteVersion(ctx context.Context, q hosts.DBTX, id string) error {
	n, err := r.exec(ctx, q, "DELETE FROM app_versions WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrVersionNotFound
	}
	return nil
}

// ---- metrics ----

// InsertMetrics stores minute rows; a row for an (app, minute) that already exists is kept (a restart within
// the same minute writes that minute again).
func (r *Repo) InsertMetrics(ctx context.Context, q hosts.DBTX, rows []MetricRow) error {
	for _, m := range rows {
		if _, err := r.exec(ctx, q, "INSERT INTO app_metrics (app_id, ts, rss_avg, rss_max, cpu_ratio_avg, processes_max) VALUES (?, ?, ?, ?, ?, ?) "+
			"ON CONFLICT (app_id, ts) DO NOTHING",
			m.AppID, m.TS.UnixMilli(), m.RSSAvg, m.RSSMax, m.CPURatioAvg, m.ProcessesMax); err != nil {
			return err
		}
	}
	return nil
}

// Metrics aggregates the rows of [from, to) into buckets of step (aligned to the Unix epoch, at least one minute),
// oldest first: RSSAvg and CPURatioAvg are the averages of the minute averages, RSSMax and ProcessesMax the maximums.
func (r *Repo) Metrics(ctx context.Context, q hosts.DBTX, appID string, from, to time.Time, step time.Duration) ([]MetricPoint, error) {
	stepMs := max(step, time.Minute).Milliseconds()
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT ts, rss_avg, rss_max, cpu_ratio_avg, processes_max FROM app_metrics "+
		"WHERE app_id = ? AND ts >= ? AND ts < ? ORDER BY ts"), appID, from.UnixMilli(), to.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var (
		out      []MetricPoint
		n        int64
		rssSum   int64
		cpuSum   float64
		bucketMs int64 = -1
	)
	flush := func() {
		if n == 0 {
			return
		}
		p := &out[len(out)-1]
		p.RSSAvg, p.CPURatioAvg = rssSum/n, cpuSum/float64(n)
	}
	for rows.Next() {
		var m MetricRow
		var ts int64
		if err := rows.Scan(&ts, &m.RSSAvg, &m.RSSMax, &m.CPURatioAvg, &m.ProcessesMax); err != nil {
			return nil, err
		}
		if b := ts - ts%stepMs; b != bucketMs {
			flush()
			bucketMs, n, rssSum, cpuSum = b, 0, 0, 0
			out = append(out, MetricPoint{Time: time.UnixMilli(b).UTC()})
		}
		p := &out[len(out)-1]
		n++
		rssSum += m.RSSAvg
		cpuSum += m.CPURatioAvg
		p.RSSMax = max(p.RSSMax, m.RSSMax)
		p.ProcessesMax = max(p.ProcessesMax, m.ProcessesMax)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	flush()
	return out, nil
}

// PruneMetrics deletes metric rows older than before in chunks of at most 5000 rows and returns the number deleted.
func (r *Repo) PruneMetrics(ctx context.Context, before time.Time) (int64, error) {
	query := fmt.Sprintf("DELETE FROM app_metrics WHERE (app_id, ts) IN (SELECT app_id, ts FROM app_metrics WHERE ts < ? LIMIT %d)", pruneChunk)
	var total int64
	for {
		n, err := r.exec(ctx, r.s.DB, query, before.UnixMilli())
		if err != nil {
			return total, err
		}
		total += n
		if n == 0 {
			return total, nil
		}
	}
}

// ---- previews ----

const previewCols = "app_id, slug, branch, version_id, uid, port, updated_at"

// PutPreview stores the preview (app, slug): a new row gets UID = UIDBase + the smallest slot free across apps and
// previews (its own uid, Ruling P14-U), an existing row keeps its uid and gets the new branch, version and port.
// It sets UID and UpdatedAt. Callers serialize (the apps service mutex), like Insert.
func (r *Repo) PutPreview(ctx context.Context, q hosts.DBTX, p *Preview) error {
	now := r.stamp()
	var uid int
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT uid FROM app_previews WHERE app_id = ? AND slug = ?"), p.AppID, p.Slug).Scan(&uid)
	switch {
	case err == nil:
		if _, err := r.exec(ctx, q, "UPDATE app_previews SET branch = ?, version_id = ?, port = ?, updated_at = ? WHERE app_id = ? AND slug = ?",
			p.Branch, p.VersionID, p.Port, now.UnixMilli(), p.AppID, p.Slug); err != nil {
			return err
		}
	case errors.Is(err, sql.ErrNoRows):
		if uid, err = r.freeUID(ctx, q, "previews"); err != nil {
			return err
		}
		if _, err := r.exec(ctx, q, "INSERT INTO app_previews ("+previewCols+") VALUES (?, ?, ?, ?, ?, ?, ?)",
			p.AppID, p.Slug, p.Branch, p.VersionID, uid, p.Port, now.UnixMilli()); err != nil {
			return err
		}
	default:
		return err
	}
	p.UID, p.UpdatedAt = uid, now
	return nil
}

// Previews lists the previews of an app by slug.
func (r *Repo) Previews(ctx context.Context, q hosts.DBTX, appID string) ([]Preview, error) {
	return r.previews(ctx, q, "SELECT "+previewCols+" FROM app_previews WHERE app_id = ? ORDER BY slug", appID)
}

// AllPreviews lists the previews of every app by app ID and slug.
func (r *Repo) AllPreviews(ctx context.Context, q hosts.DBTX) ([]Preview, error) {
	return r.previews(ctx, q, "SELECT "+previewCols+" FROM app_previews ORDER BY app_id, slug")
}

func (r *Repo) previews(ctx context.Context, q hosts.DBTX, query string, args ...any) ([]Preview, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Preview
	for rows.Next() {
		var (
			p  Preview
			up int64
		)
		if err := rows.Scan(&p.AppID, &p.Slug, &p.Branch, &p.VersionID, &p.UID, &p.Port, &up); err != nil {
			return nil, err
		}
		p.UpdatedAt = fromMillis(up)
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetPreviewPort stores the port of a preview instance (nginx routes there).
func (r *Repo) SetPreviewPort(ctx context.Context, q hosts.DBTX, appID, slug string, port int) error {
	n, err := r.exec(ctx, q, "UPDATE app_previews SET port = ? WHERE app_id = ? AND slug = ?", port, appID, slug)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrPreviewNotFound
	}
	return nil
}

// DeletePreview removes the preview row; its uid slot is free again. A missing row gives ErrPreviewNotFound.
func (r *Repo) DeletePreview(ctx context.Context, q hosts.DBTX, appID, slug string) error {
	n, err := r.exec(ctx, q, "DELETE FROM app_previews WHERE app_id = ? AND slug = ?", appID, slug)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrPreviewNotFound
	}
	return nil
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
		return Settings{}, fmt.Errorf("apps settings: %w", err)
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
