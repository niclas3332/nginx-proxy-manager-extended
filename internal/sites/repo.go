package sites

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Repo stores sites, versions and release sources. Every method runs inside the caller's q.
type Repo struct {
	s   *store.Store
	now func() time.Time
}

func NewRepo(s *store.Store, now func() time.Time) *Repo { return &Repo{s: s, now: now} }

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

// ---- sites ----

const siteCols = "id, name, keep_versions, active_version_id, previous_version_id, next_number, created_at, updated_at"

func scanSite(sc scanner) (Site, error) {
	var (
		s        Site
		cre, upd int64
	)
	if err := sc.Scan(&s.ID, &s.Name, &s.KeepVersions, &s.ActiveVersionID, &s.PreviousVersionID, &s.NextNumber, &cre, &upd); err != nil {
		return Site{}, err
	}
	s.CreatedAt, s.UpdatedAt = fromMillis(cre), fromMillis(upd)
	return s, nil
}

// Insert sets ID, NextNumber (1), CreatedAt and UpdatedAt. A taken name gives ErrNameTaken.
func (r *Repo) Insert(ctx context.Context, q hosts.DBTX, s *Site) error {
	id, err := newID()
	if err != nil {
		return err
	}
	now := r.stamp()
	s.ID, s.NextNumber, s.CreatedAt, s.UpdatedAt = id, 1, now, now
	_, err = r.exec(ctx, q, "INSERT INTO sites ("+siteCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		s.ID, s.Name, s.KeepVersions, s.ActiveVersionID, s.PreviousVersionID, s.NextNumber, now.UnixMilli(), now.UnixMilli())
	if store.IsUniqueViolation(err) {
		return ErrNameTaken
	}
	return err
}

// Update writes name and keep_versions; the active/previous IDs go through SetActive.
func (r *Repo) Update(ctx context.Context, q hosts.DBTX, s Site) error {
	n, err := r.exec(ctx, q, "UPDATE sites SET name = ?, keep_versions = ?, updated_at = ? WHERE id = ?",
		s.Name, s.KeepVersions, r.stamp().UnixMilli(), s.ID)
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

func (r *Repo) getSite(ctx context.Context, q hosts.DBTX, col, val string) (Site, error) {
	s, err := scanSite(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+siteCols+" FROM sites WHERE "+col+" = ?"), val))
	if errors.Is(err, sql.ErrNoRows) {
		return Site{}, ErrNotFound
	}
	return s, err
}

func (r *Repo) Get(ctx context.Context, q hosts.DBTX, id string) (Site, error) {
	return r.getSite(ctx, q, "id", id)
}

func (r *Repo) GetByName(ctx context.Context, q hosts.DBTX, name string) (Site, error) {
	return r.getSite(ctx, q, "name", name)
}

func (r *Repo) List(ctx context.Context, q hosts.DBTX) ([]Site, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+siteCols+" FROM sites ORDER BY name"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		s, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Delete removes the site; versions and the release source go with it (foreign key cascade).
func (r *Repo) Delete(ctx context.Context, q hosts.DBTX, id string) error {
	n, err := r.exec(ctx, q, "DELETE FROM sites WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- versions ----

const versionCols = "id, site_id, number, source, source_ref, label, files, size_bytes, archive_sha256, created_by, created_at, activated_at, preview_slug"

func scanVersion(sc scanner) (Version, error) {
	var (
		v        Version
		src      string
		cre, act int64
	)
	if err := sc.Scan(&v.ID, &v.SiteID, &v.Number, &src, &v.SourceRef, &v.Label, &v.Files, &v.SizeBytes, &v.SHA256, &v.CreatedBy, &cre, &act, &v.PreviewSlug); err != nil {
		return Version{}, err
	}
	v.Source, v.CreatedAt, v.ActivatedAt = Source(src), fromMillis(cre), fromMillis(act)
	return v, nil
}

// InsertVersion takes the site's next number (and increments it) in the caller's transaction.
// It sets Number and CreatedAt, and ID when it is empty (a deploy names the version directory before the insert).
func (r *Repo) InsertVersion(ctx context.Context, q hosts.DBTX, v *Version) error {
	var number int
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT next_number FROM sites WHERE id = ?"), v.SiteID).Scan(&number)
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
	if _, err := r.exec(ctx, q, "INSERT INTO site_versions ("+versionCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		v.ID, v.SiteID, v.Number, string(v.Source), v.SourceRef, v.Label, v.Files, v.SizeBytes, v.SHA256, v.CreatedBy, now.UnixMilli(), toMillis(v.ActivatedAt), v.PreviewSlug); err != nil {
		return err
	}
	_, err = r.exec(ctx, q, "UPDATE sites SET next_number = ?, updated_at = ? WHERE id = ?", number+1, now.UnixMilli(), v.SiteID)
	return err
}

func (r *Repo) queryVersions(ctx context.Context, q hosts.DBTX, query string, args ...any) ([]Version, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind(query), args...)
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

// Versions lists a site's versions, newest number first.
func (r *Repo) Versions(ctx context.Context, q hosts.DBTX, siteID string) ([]Version, error) {
	return r.queryVersions(ctx, q, "SELECT "+versionCols+" FROM site_versions WHERE site_id = ? ORDER BY number DESC", siteID)
}

// AllVersions lists every version of every site (start-up load and the storage gauge).
func (r *Repo) AllVersions(ctx context.Context, q hosts.DBTX) ([]Version, error) {
	return r.queryVersions(ctx, q, "SELECT "+versionCols+" FROM site_versions ORDER BY site_id, number DESC")
}

// Version finds one version of a site by its ID or its decimal number (1 to the int32 maximum). Any other ref
// gives ErrVersionNotFound without a query (Postgres would fail on an out-of-range number, NUL or invalid UTF-8).
func (r *Repo) Version(ctx context.Context, q hosts.DBTX, siteID, ref string) (Version, error) {
	query, arg := "SELECT "+versionCols+" FROM site_versions WHERE site_id = ? AND id = ?", any(ref)
	if n, err := strconv.ParseInt(ref, 10, 32); err == nil {
		if n < 1 {
			return Version{}, ErrVersionNotFound
		}
		query, arg = "SELECT "+versionCols+" FROM site_versions WHERE site_id = ? AND number = ?", n
	} else if _, err := uuid.Parse(ref); err != nil {
		return Version{}, ErrVersionNotFound
	}
	v, err := scanVersion(q.QueryRowContext(ctx, r.s.Rebind(query), siteID, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return Version{}, ErrVersionNotFound
	}
	return v, err
}

func (r *Repo) DeleteVersion(ctx context.Context, q hosts.DBTX, id string) error {
	n, err := r.exec(ctx, q, "DELETE FROM site_versions WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrVersionNotFound
	}
	return nil
}

// SetActive stores the active and previous version IDs (” = none) and stamps the new active version's activated_at.
func (r *Repo) SetActive(ctx context.Context, q hosts.DBTX, siteID, active, previous string, at time.Time) error {
	n, err := r.exec(ctx, q, "UPDATE sites SET active_version_id = ?, previous_version_id = ?, updated_at = ? WHERE id = ?",
		active, previous, r.stamp().UnixMilli(), siteID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if active == "" {
		return nil
	}
	n, err = r.exec(ctx, q, "UPDATE site_versions SET activated_at = ? WHERE id = ? AND site_id = ?", at.UnixMilli(), active, siteID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrVersionNotFound
	}
	return nil
}

// ClearPreviewSlug turns a preview version into a regular one (it was activated: keep-N counts it from now on).
func (r *Repo) ClearPreviewSlug(ctx context.Context, q hosts.DBTX, versionID string) error {
	_, err := r.exec(ctx, q, "UPDATE site_versions SET preview_slug = '' WHERE id = ? AND preview_slug <> ''", versionID)
	return err
}

// ---- previews ----

const previewCols = "site_id, slug, branch, version_id, updated_at"

func scanPreview(sc scanner) (Preview, error) {
	var (
		p   Preview
		upd int64
	)
	if err := sc.Scan(&p.SiteID, &p.Slug, &p.Branch, &p.VersionID, &upd); err != nil {
		return Preview{}, err
	}
	p.UpdatedAt = fromMillis(upd)
	return p, nil
}

func (r *Repo) queryPreviews(ctx context.Context, q hosts.DBTX, query string, args ...any) ([]Preview, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Preview
	for rows.Next() {
		p, err := scanPreview(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Previews lists a site's preview rows by slug.
func (r *Repo) Previews(ctx context.Context, q hosts.DBTX, siteID string) ([]Preview, error) {
	return r.queryPreviews(ctx, q, "SELECT "+previewCols+" FROM site_previews WHERE site_id = ? ORDER BY slug", siteID)
}

// AllPreviews lists every preview row (start-up load).
func (r *Repo) AllPreviews(ctx context.Context, q hosts.DBTX) ([]Preview, error) {
	return r.queryPreviews(ctx, q, "SELECT "+previewCols+" FROM site_previews ORDER BY site_id, slug")
}

// Preview returns the row of a slug; ok is false when there is none.
func (r *Repo) Preview(ctx context.Context, q hosts.DBTX, siteID, slug string) (Preview, bool, error) {
	p, err := scanPreview(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+previewCols+" FROM site_previews WHERE site_id = ? AND slug = ?"), siteID, slug))
	if errors.Is(err, sql.ErrNoRows) {
		return Preview{}, false, nil
	}
	return p, err == nil, err
}

// PutPreview inserts or replaces the row of p.SiteID/p.Slug and stamps UpdatedAt.
func (r *Repo) PutPreview(ctx context.Context, q hosts.DBTX, p *Preview) error {
	p.UpdatedAt = r.stamp()
	n, err := r.exec(ctx, q, "UPDATE site_previews SET branch = ?, version_id = ?, updated_at = ? WHERE site_id = ? AND slug = ?",
		p.Branch, p.VersionID, p.UpdatedAt.UnixMilli(), p.SiteID, p.Slug)
	if err != nil || n > 0 {
		return err
	}
	_, err = r.exec(ctx, q, "INSERT INTO site_previews ("+previewCols+") VALUES (?, ?, ?, ?, ?)",
		p.SiteID, p.Slug, p.Branch, p.VersionID, p.UpdatedAt.UnixMilli())
	return err
}

func (r *Repo) DeletePreview(ctx context.Context, q hosts.DBTX, siteID, slug string) error {
	_, err := r.exec(ctx, q, "DELETE FROM site_previews WHERE site_id = ? AND slug = ?", siteID, slug)
	return err
}

// DeletePreviewsOfVersion removes the rows that point at a version and returns their slugs.
func (r *Repo) DeletePreviewsOfVersion(ctx context.Context, q hosts.DBTX, siteID, versionID string) ([]string, error) {
	ps, err := r.queryPreviews(ctx, q, "SELECT "+previewCols+" FROM site_previews WHERE site_id = ? AND version_id = ?", siteID, versionID)
	if err != nil || len(ps) == 0 {
		return nil, err
	}
	if _, err := r.exec(ctx, q, "DELETE FROM site_previews WHERE site_id = ? AND version_id = ?", siteID, versionID); err != nil {
		return nil, err
	}
	slugs := make([]string, len(ps))
	for i, p := range ps {
		slugs[i] = p.Slug
	}
	return slugs, nil
}

// ---- release sources ----

const sourceCols = "site_id, enabled, repo, asset_name, interval_minutes, auto_activate, token_sealed, etag, last_check_at, next_check_at, " +
	"last_result, deployed_key, failed_key, failures, last_error, rate_limited_until"

func scanSource(sc scanner) (ReleaseSource, error) {
	var (
		s                         ReleaseSource
		enabled, auto             int
		lastCheck, nextCheck, rlu int64
	)
	if err := sc.Scan(&s.SiteID, &enabled, &s.Repo, &s.AssetName, &s.IntervalMinutes, &auto, &s.TokenSealed, &s.ETag, &lastCheck, &nextCheck,
		&s.LastResult, &s.DeployedKey, &s.FailedKey, &s.Failures, &s.LastError, &rlu); err != nil {
		return ReleaseSource{}, err
	}
	s.Enabled, s.AutoActivate = enabled != 0, auto != 0
	s.LastCheckAt, s.NextCheckAt, s.RateLimitedUntil = fromMillis(lastCheck), fromMillis(nextCheck), fromMillis(rlu)
	return s, nil
}

// ReleaseSource returns the site's release source; ok is false when none is set.
func (r *Repo) ReleaseSource(ctx context.Context, q hosts.DBTX, siteID string) (ReleaseSource, bool, error) {
	s, err := scanSource(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+sourceCols+" FROM site_release_sources WHERE site_id = ?"), siteID))
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseSource{}, false, nil
	}
	return s, err == nil, err
}

// PutReleaseSource inserts or replaces the source of rs.SiteID (created_at is kept on replace) in one statement, so
// two concurrent puts never race between an UPDATE and an INSERT.
func (r *Repo) PutReleaseSource(ctx context.Context, q hosts.DBTX, rs ReleaseSource) error {
	now := r.stamp().UnixMilli()
	_, err := r.exec(ctx, q, "INSERT INTO site_release_sources ("+sourceCols+", created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "+
		"ON CONFLICT (site_id) DO UPDATE SET enabled = excluded.enabled, repo = excluded.repo, asset_name = excluded.asset_name, "+
		"interval_minutes = excluded.interval_minutes, auto_activate = excluded.auto_activate, token_sealed = excluded.token_sealed, "+
		"etag = excluded.etag, last_check_at = excluded.last_check_at, next_check_at = excluded.next_check_at, last_result = excluded.last_result, "+
		"deployed_key = excluded.deployed_key, failed_key = excluded.failed_key, failures = excluded.failures, last_error = excluded.last_error, "+
		"rate_limited_until = excluded.rate_limited_until, updated_at = excluded.updated_at",
		rs.SiteID, boolInt(rs.Enabled), rs.Repo, rs.AssetName, rs.IntervalMinutes, boolInt(rs.AutoActivate), rs.TokenSealed,
		rs.ETag, toMillis(rs.LastCheckAt), toMillis(rs.NextCheckAt), rs.LastResult, rs.DeployedKey, rs.FailedKey, rs.Failures, rs.LastError, toMillis(rs.RateLimitedUntil), now, now)
	return err
}

func (r *Repo) DeleteReleaseSource(ctx context.Context, q hosts.DBTX, siteID string) error {
	_, err := r.exec(ctx, q, "DELETE FROM site_release_sources WHERE site_id = ?", siteID)
	return err
}

// DueReleaseSources lists enabled sources whose next check is at or before now.
func (r *Repo) DueReleaseSources(ctx context.Context, q hosts.DBTX, now time.Time) ([]ReleaseSource, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+sourceCols+" FROM site_release_sources WHERE enabled = 1 AND next_check_at <= ? ORDER BY next_check_at, site_id"), now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReleaseSource
	for rows.Next() {
		s, err := scanSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
