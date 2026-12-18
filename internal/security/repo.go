package security

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/osv"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	settingsKey     = "security.settings"
	pruneChunk      = 5000
	resolvedKeepFor = 90 * 24 * time.Hour
	vulnKeepFor     = 30 * 24 * time.Hour
	defaultLimit    = 500
)

// Repo stores inventories, target states, findings and the OSV record cache. Every method except Prune and the
// settings runs inside the caller's q.
type Repo struct {
	s   *store.Store
	now func() time.Time
}

func NewRepo(s *store.Store, now func() time.Time) *Repo { return &Repo{s: s, now: now} }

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

func jsonList(v []string) (string, error) {
	if v == nil {
		v = []string{}
	}
	b, err := json.Marshal(v)
	return string(b), err
}

// ---- inventories ----

func (r *Repo) PutInventory(ctx context.Context, q hosts.DBTX, inv StoredInventory) error {
	lf, err := json.Marshal(append([]lockfile.Info{}, inv.Lockfiles...))
	if err != nil {
		return err
	}
	pk, err := json.Marshal(append([]lockfile.Package{}, inv.Packages...))
	if err != nil {
		return err
	}
	_, err = r.exec(ctx, q, `INSERT INTO sec_inventories (target_kind, target_id, version_id, origin, lockfiles_json, packages_json, package_count, truncated, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (target_kind, version_id) DO UPDATE SET target_id = excluded.target_id, origin = excluded.origin,
 lockfiles_json = excluded.lockfiles_json, packages_json = excluded.packages_json, package_count = excluded.package_count,
 truncated = excluded.truncated, created_at = excluded.created_at`,
		inv.Kind, inv.TargetID, inv.VersionID, inv.Origin, string(lf), string(pk), len(inv.Packages), boolInt(inv.Truncated), toMillis(inv.CreatedAt))
	return err
}

func (r *Repo) Inventory(ctx context.Context, q hosts.DBTX, kind, versionID string) (StoredInventory, bool, error) {
	var (
		inv        StoredInventory
		lf, pk     string
		trunc      int
		created    int64
		packageCnt int
	)
	err := q.QueryRowContext(ctx, r.s.Rebind(`SELECT target_kind, target_id, version_id, origin, lockfiles_json, packages_json, package_count, truncated, created_at
FROM sec_inventories WHERE target_kind = ? AND version_id = ?`), kind, versionID).
		Scan(&inv.Kind, &inv.TargetID, &inv.VersionID, &inv.Origin, &lf, &pk, &packageCnt, &trunc, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return StoredInventory{}, false, nil
	}
	if err != nil {
		return StoredInventory{}, false, err
	}
	if err := json.Unmarshal([]byte(lf), &inv.Lockfiles); err != nil {
		return StoredInventory{}, false, fmt.Errorf("inventory lockfiles: %w", err)
	}
	if err := json.Unmarshal([]byte(pk), &inv.Packages); err != nil {
		return StoredInventory{}, false, fmt.Errorf("inventory packages: %w", err)
	}
	inv.Truncated = trunc != 0
	inv.CreatedAt = fromMillis(created)
	return inv, true, nil
}

// InventorySummary is an inventory without its package list (Overview reads it every minute for every target).
type InventorySummary struct {
	Kind, TargetID, VersionID string
	Lockfiles                 []lockfile.Info
	Packages                  int
}

// ListInventorySummaries returns the lockfile list and package count of every stored inventory, keyed by
// "<kind>:<version id>"; the package lists are not read.
func (r *Repo) ListInventorySummaries(ctx context.Context, q hosts.DBTX) (map[string]InventorySummary, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind(`SELECT target_kind, target_id, version_id, lockfiles_json, package_count FROM sec_inventories`))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]InventorySummary{}
	for rows.Next() {
		var (
			sum InventorySummary
			lf  string
		)
		if err := rows.Scan(&sum.Kind, &sum.TargetID, &sum.VersionID, &lf, &sum.Packages); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(lf), &sum.Lockfiles); err != nil {
			return nil, fmt.Errorf("inventory lockfiles: %w", err)
		}
		out[sum.Kind+":"+sum.VersionID] = sum
	}
	return out, rows.Err()
}

// PruneInventories removes the inventories whose version row is gone (tables site_versions and app_versions of the
// sites and apps packages). Inventories of stored versions stay, so a rollback finds its build inventory.
func (r *Repo) PruneInventories(ctx context.Context, q hosts.DBTX) (int64, error) {
	var n int64
	for _, k := range []struct{ kind, table string }{{lockfile.KindSite, "site_versions"}, {lockfile.KindApp, "app_versions"}} {
		c, err := r.exec(ctx, q, `DELETE FROM sec_inventories WHERE target_kind = ? AND version_id NOT IN (SELECT id FROM `+k.table+`)`, k.kind)
		if err != nil {
			return n, err
		}
		n += c
	}
	return n, nil
}

// ---- target states ----

func (r *Repo) TargetStates(ctx context.Context, q hosts.DBTX) ([]TargetState, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind(`SELECT target_kind, target_id, version_id, status, packages, note, last_scan_at, last_success_at, next_scan_at, failures, last_error
FROM sec_targets ORDER BY target_kind, target_id`))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetState
	for rows.Next() {
		var s TargetState
		var status string
		var last, success, next int64
		if err := rows.Scan(&s.Kind, &s.ID, &s.VersionID, &status, &s.Packages, &s.Note, &last, &success, &next, &s.Failures, &s.LastError); err != nil {
			return nil, err
		}
		s.Status = Status(status)
		s.LastScanAt, s.LastSuccessAt, s.NextScanAt = fromMillis(last), fromMillis(success), fromMillis(next)
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *Repo) PutTargetState(ctx context.Context, q hosts.DBTX, s TargetState) error {
	_, err := r.exec(ctx, q, `INSERT INTO sec_targets (target_kind, target_id, version_id, status, packages, note, last_scan_at, last_success_at, next_scan_at, failures, last_error)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (target_kind, target_id) DO UPDATE SET version_id = excluded.version_id, status = excluded.status, packages = excluded.packages,
 note = excluded.note, last_scan_at = excluded.last_scan_at, last_success_at = excluded.last_success_at, next_scan_at = excluded.next_scan_at,
 failures = excluded.failures, last_error = excluded.last_error`,
		s.Kind, s.ID, s.VersionID, string(s.Status), s.Packages, s.Note, toMillis(s.LastScanAt), toMillis(s.LastSuccessAt), toMillis(s.NextScanAt), s.Failures, s.LastError)
	return err
}

// DeleteTarget removes the state, findings and inventories of a target.
func (r *Repo) DeleteTarget(ctx context.Context, q hosts.DBTX, kind, id string) error {
	for _, t := range []string{"sec_targets", "sec_findings", "sec_inventories"} {
		if _, err := r.exec(ctx, q, `DELETE FROM `+t+` WHERE target_kind = ? AND target_id = ?`, kind, id); err != nil {
			return err
		}
	}
	return nil
}

// ---- findings ----

const findingCols = `id, target_kind, target_id, ecosystem, package, vuln_id, versions_json, aliases_json, lockfiles_json, summary, severity, score,
 fixed_version, malicious, dev, published_at, first_seen_at, last_seen_at, resolved_at`

type scanner interface{ Scan(dest ...any) error }

func scanFinding(sc scanner) (Finding, error) {
	var f Finding
	var vj, aj, lj string
	var mal, dev int
	var pub, first, last, res int64
	if err := sc.Scan(&f.ID, &f.TargetKind, &f.TargetID, &f.Ecosystem, &f.Package, &f.VulnID, &vj, &aj, &lj, &f.Summary, &f.Severity, &f.Score,
		&f.FixedVersion, &mal, &dev, &pub, &first, &last, &res); err != nil {
		return Finding{}, err
	}
	for _, p := range []struct {
		src string
		dst *[]string
	}{{vj, &f.Versions}, {aj, &f.Aliases}, {lj, &f.Lockfiles}} {
		if err := json.Unmarshal([]byte(p.src), p.dst); err != nil {
			return Finding{}, fmt.Errorf("finding %s: %w", f.ID, err)
		}
	}
	f.TargetID, f.Preview = SplitKey(f.TargetID)
	f.Malicious, f.Dev = mal != 0, dev != 0
	f.PublishedAt, f.FirstSeenAt, f.LastSeenAt, f.ResolvedAt = fromMillis(pub), fromMillis(first), fromMillis(last), fromMillis(res)
	return f, nil
}

func (r *Repo) queryFindings(ctx context.Context, q hosts.DBTX, where string, args ...any) ([]Finding, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind(`SELECT `+findingCols+` FROM sec_findings `+where), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (r *Repo) OpenFindings(ctx context.Context, q hosts.DBTX, kind, id string) ([]Finding, error) {
	return r.queryFindings(ctx, q, `WHERE target_kind = ? AND target_id = ? AND resolved_at = 0`, kind, id)
}

func (r *Repo) GetFinding(ctx context.Context, q hosts.DBTX, id string) (Finding, error) {
	fs, err := r.queryFindings(ctx, q, `WHERE id = ?`, id)
	if err != nil {
		return Finding{}, err
	}
	if len(fs) == 0 {
		return Finding{}, ErrFindingNotFound
	}
	return fs[0], nil
}

func findingKey(f Finding) string {
	return f.Ecosystem + "\x00" + f.Package + "\x00" + f.VulnID
}

// ApplyFindings makes current the open set of the target (id = the stored target ID, PreviewKey for a preview): new findings are inserted, known ones updated (a resolved one is
// reopened and keeps its ID and first_seen), open ones missing from current are resolved at now.
func (r *Repo) ApplyFindings(ctx context.Context, q hosts.DBTX, kind, id string, current []Finding, now time.Time) ([]Finding, int, error) {
	existing, err := r.queryFindings(ctx, q, `WHERE target_kind = ? AND target_id = ?`, kind, id)
	if err != nil {
		return nil, 0, err
	}
	byKey := make(map[string]Finding, len(existing))
	for _, f := range existing {
		byKey[findingKey(f)] = f
	}
	var added []Finding
	seen := map[string]bool{}
	for _, f := range current {
		k := findingKey(f)
		if seen[k] {
			continue
		}
		seen[k] = true
		f.TargetKind, f.TargetID = kind, id
		f.LastSeenAt, f.ResolvedAt = now, time.Time{}
		vj, err := jsonList(f.Versions)
		if err != nil {
			return nil, 0, err
		}
		aj, err := jsonList(f.Aliases)
		if err != nil {
			return nil, 0, err
		}
		lj, err := jsonList(f.Lockfiles)
		if err != nil {
			return nil, 0, err
		}
		old, ok := byKey[k]
		if ok {
			f.ID, f.FirstSeenAt = old.ID, old.FirstSeenAt
			if _, err := r.exec(ctx, q, `UPDATE sec_findings SET versions_json = ?, aliases_json = ?, lockfiles_json = ?, summary = ?, severity = ?, score = ?,
 fixed_version = ?, malicious = ?, dev = ?, published_at = ?, last_seen_at = ?, resolved_at = 0 WHERE id = ?`,
				vj, aj, lj, f.Summary, f.Severity, f.Score, f.FixedVersion, boolInt(f.Malicious), boolInt(f.Dev), toMillis(f.PublishedAt), toMillis(now), f.ID); err != nil {
				return nil, 0, err
			}
			if !old.ResolvedAt.IsZero() {
				added = append(added, f)
			}
			continue
		}
		u, err := uuid.NewV7()
		if err != nil {
			return nil, 0, err
		}
		f.ID, f.FirstSeenAt = u.String(), now
		if _, err := r.exec(ctx, q, `INSERT INTO sec_findings (`+findingCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
			f.ID, kind, id, f.Ecosystem, f.Package, f.VulnID, vj, aj, lj, f.Summary, f.Severity, f.Score, f.FixedVersion,
			boolInt(f.Malicious), boolInt(f.Dev), toMillis(f.PublishedAt), toMillis(now), toMillis(now)); err != nil {
			return nil, 0, err
		}
		added = append(added, f)
	}
	resolved := 0
	for _, old := range existing {
		if old.ResolvedAt.IsZero() && !seen[findingKey(old)] {
			if _, err := r.exec(ctx, q, `UPDATE sec_findings SET resolved_at = ? WHERE id = ?`, toMillis(now), old.ID); err != nil {
				return nil, 0, err
			}
			resolved++
		}
	}
	return added, resolved, nil
}

// ListFindings returns the findings that match f, worst first. The bool is true when more matched than Limit.
func (r *Repo) ListFindings(ctx context.Context, q hosts.DBTX, f FindingFilter) ([]Finding, bool, error) {
	where, args := []string{"1 = 1"}, []any{}
	if f.Kind != "" {
		where, args = append(where, "target_kind = ?"), append(args, f.Kind)
	}
	switch {
	case f.TargetID != "" && f.Previews:
		where, args = append(where, "(target_id = ? OR target_id LIKE ?)"), append(args, f.TargetID, f.TargetID+":%")
	case f.TargetID != "":
		where, args = append(where, "target_id = ?"), append(args, f.TargetID)
	case !f.Previews:
		where = append(where, "target_id NOT LIKE '%:%'")
	}
	switch f.Status {
	case "resolved":
		where = append(where, "resolved_at > 0")
	case "all":
	default:
		where = append(where, "resolved_at = 0")
	}
	if !f.IncludeDev {
		where = append(where, "dev = 0")
	}
	all, err := r.queryFindings(ctx, q, "WHERE "+strings.Join(where, " AND "), args...)
	if err != nil {
		return nil, false, err
	}
	minRank := 0
	if f.MinSeverity != "" {
		minRank = SeverityRank(f.MinSeverity)
	}
	pkg := strings.ToLower(f.Package)
	out := all[:0]
	for _, x := range all {
		if SeverityRank(x.Severity) < minRank || (pkg != "" && !strings.Contains(strings.ToLower(x.Package), pkg)) {
			continue
		}
		if f.Allow != nil && !f.Allow(x.TargetKind, x.TargetID) {
			continue
		}
		if f.UsageOf != nil {
			x.Usage = f.UsageOf(x)
		}
		if f.Usage != "" && x.Usage != f.Usage {
			continue
		}
		out = append(out, x)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.VulnID < b.VulnID
	})
	limit := f.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

// OpenCounts returns "<kind>:<stored target id>" -> severity -> number of open findings (previews under PreviewKey).
func (r *Repo) OpenCounts(ctx context.Context, q hosts.DBTX) (map[string]map[string]int, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind(`SELECT target_kind, target_id, severity, COUNT(*) FROM sec_findings WHERE resolved_at = 0 GROUP BY target_kind, target_id, severity`))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int{}
	for rows.Next() {
		var kind, id, sev string
		var n int
		if err := rows.Scan(&kind, &id, &sev, &n); err != nil {
			return nil, err
		}
		k := kind + ":" + id
		if out[k] == nil {
			out[k] = map[string]int{}
		}
		out[k][sev] = n
	}
	return out, rows.Err()
}

// ---- OSV cache ----

func (r *Repo) CachedVulns(ctx context.Context, q hosts.DBTX, ids []string) (map[string]CachedVuln, error) {
	out := make(map[string]CachedVuln, len(ids))
	for start := 0; start < len(ids); start += 500 {
		chunk := ids[start:min(start+500, len(ids))]
		ph := strings.TrimSuffix(strings.Repeat("?, ", len(chunk)), ", ")
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := q.QueryContext(ctx, r.s.Rebind(`SELECT id, modified, data_json, fetched_at FROM sec_vulns WHERE id IN (`+ph+`)`), args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var c CachedVuln
			var data string
			var at int64
			if err := rows.Scan(&c.ID, &c.Modified, &data, &at); err != nil {
				rows.Close()
				return nil, err
			}
			if err := json.Unmarshal([]byte(data), &c.Vuln); err != nil {
				continue // unreadable record: treated as not cached
			}
			c.FetchedAt = fromMillis(at)
			out[c.ID] = c
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r *Repo) PutVuln(ctx context.Context, q hosts.DBTX, v osv.Vuln, modified string, at time.Time) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = r.exec(ctx, q, `INSERT INTO sec_vulns (id, modified, data_json, fetched_at) VALUES (?, ?, ?, ?)
ON CONFLICT (id) DO UPDATE SET modified = excluded.modified, data_json = excluded.data_json, fetched_at = excluded.fetched_at`,
		v.ID, modified, string(b), toMillis(at))
	return err
}

// Prune removes findings resolved more than 90 days ago and cached records no open finding references that were fetched
// more than 30 days ago. It runs on its own connection, in chunks.
func (r *Repo) Prune(ctx context.Context, now time.Time) error {
	for _, p := range []struct {
		query string
		keep  time.Duration
	}{
		{`DELETE FROM sec_findings WHERE id IN (SELECT id FROM sec_findings WHERE resolved_at > 0 AND resolved_at < ? LIMIT ?)`, resolvedKeepFor},
		{`DELETE FROM sec_vulns WHERE id IN (SELECT id FROM sec_vulns WHERE fetched_at < ? AND id NOT IN
 (SELECT vuln_id FROM sec_findings WHERE resolved_at = 0) LIMIT ?)`, vulnKeepFor},
	} {
		cut := now.Add(-p.keep)
		for {
			n, err := r.exec(ctx, r.s.DB, p.query, cut.UnixMilli(), pruneChunk)
			if err != nil {
				return err
			}
			if n < pruneChunk {
				break
			}
		}
	}
	return nil
}

// ---- settings ----

// errSettingsInvalid: the stored settings cannot be decoded or do not validate (not a database error).
var errSettingsInvalid = errors.New("stored security settings are invalid")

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
		return Settings{}, fmt.Errorf("%w: %v", errSettingsInvalid, err)
	}
	if st.ExcludePackages == nil {
		st.ExcludePackages = []string{}
	}
	if err := st.Validate(); err != nil {
		return Settings{}, fmt.Errorf("%w: %v", errSettingsInvalid, err)
	}
	return st, nil
}

func (r *Repo) SaveSettings(ctx context.Context, st Settings) error {
	if st.ExcludePackages == nil {
		st.ExcludePackages = []string{}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return r.s.KVSet(ctx, settingsKey, string(b))
}
