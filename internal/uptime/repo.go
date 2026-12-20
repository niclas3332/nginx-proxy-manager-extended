package uptime

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	pruneChunk    = 5000
	settingsKey   = "uptime.settings"
	insertChunk   = 200
	maxListLimit  = 500
	maxResultRows = 5000
)

// Repo stores monitors, results, hourly rollups, incidents and status pages. It never calls Normalize.
// Write methods run inside the caller's transaction (q); Prune and the settings use the store directly.
type Repo struct {
	s   *store.Store
	now func() time.Time
	box *secretbox.Box // seals the monitor secrets; nil: monitors with secrets cannot be stored or read
}

func NewRepo(s *store.Store, now func() time.Time) *Repo { return &Repo{s: s, now: now} }

func (r *Repo) stamp() time.Time { return time.UnixMilli(r.now().UnixMilli()).UTC() }

func newID(id *string) error {
	if *id != "" {
		return nil
	}
	u, err := uuid.NewV7()
	if err != nil {
		return err
	}
	*id = u.String()
	return nil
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

func placeholders(n int) string { return "(" + strings.TrimSuffix(strings.Repeat("?,", n), ",") + ")" }

func strArgs(ids []string) []any {
	a := make([]any, len(ids))
	for i, id := range ids {
		a[i] = id
	}
	return a
}

// ---- monitors ----

const monitorCols = "id, name, type, enabled, host_id, managed, interval_s, timeout_s, failure_threshold, severity, config_json, " +
	"state, state_since, failures, last_check_at, last_ms, last_error, cert_not_after, created_at, updated_at, secrets_sealed"

// monitorSecrets is the sealed part of a monitor (AAD uptime_monitor:<id>).
type monitorSecrets struct {
	Headers           map[string]string `json:"headers,omitempty"` // secret header name → value
	BasicAuthPassword string            `json:"basic_auth_password,omitempty"`
}

func secretsAAD(id string) string { return "uptime_monitor:" + id }

// sealSecrets returns the sealed secrets of m, "" when it has none.
func (r *Repo) sealSecrets(m *Monitor) (string, error) {
	if !m.HTTP.hasSecrets() {
		return "", nil
	}
	if r.box == nil {
		return "", errors.New("uptime: no secret box to seal the monitor secrets")
	}
	sec := monitorSecrets{BasicAuthPassword: m.HTTP.BasicAuthPassword}
	for _, h := range m.HTTP.Headers {
		if h.Secret {
			if sec.Headers == nil {
				sec.Headers = map[string]string{}
			}
			sec.Headers[h.Name] = h.Value
		}
	}
	b, err := json.Marshal(sec)
	if err != nil {
		return "", err
	}
	return r.box.Seal(b, secretsAAD(m.ID))
}

// openSecrets puts the sealed secrets into m.
func (r *Repo) openSecrets(m *Monitor, sealed string) error {
	if sealed == "" || m.HTTP == nil {
		return nil
	}
	if r.box == nil {
		return fmt.Errorf("monitor %s: no secret box to open its secrets", m.ID)
	}
	b, err := r.box.Open(sealed, secretsAAD(m.ID))
	if err != nil {
		return fmt.Errorf("monitor %s: open secrets: %w", m.ID, err)
	}
	var sec monitorSecrets
	if err := json.Unmarshal(b, &sec); err != nil {
		return fmt.Errorf("monitor %s: secrets: %w", m.ID, err)
	}
	for i := range m.HTTP.Headers {
		if h := &m.HTTP.Headers[i]; h.Secret {
			h.Value = sec.Headers[h.Name]
		}
	}
	if m.HTTP.BasicAuthUser != "" {
		m.HTTP.BasicAuthPassword = sec.BasicAuthPassword
	}
	return nil
}

func configJSON(m *Monitor) (string, error) {
	var v any
	switch m.Type {
	case TypeHTTP:
		if m.HTTP == nil {
			return "", fmt.Errorf("monitor %s: no http config", m.ID)
		}
		red := m.HTTP.redacted()
		v = &red
	case TypeTCP:
		v = m.TCP
	case TypePing:
		v = m.Ping
	case TypeCert:
		v = m.Cert
	case TypePassive:
		v = m.Passive
	case TypeTraffic:
		v = m.Traffic
	default:
		return "", fmt.Errorf("unknown monitor type %q", m.Type)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	// check_from and down_rule are written only when they are not the defaults, so the config of a monitor that
	// checks from this instance stays as before (older images ignore the keys and check from the controller only).
	if !m.CheckFrom.Multi() && (m.DownRule == "" || m.DownRule == DownAll) {
		return string(b), nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err != nil {
		return "", err
	}
	cf := m.CheckFrom
	if cf.Mode == "" {
		cf.Mode = CheckLocal
	}
	if obj["check_from"], err = json.Marshal(cf); err != nil {
		return "", err
	}
	if obj["down_rule"], err = json.Marshal(cmp.Or(m.DownRule, DownAll)); err != nil {
		return "", err
	}
	b, err = json.Marshal(obj)
	return string(b), err
}

// locationConfig is the part of config_json that says where the checks run.
type locationConfig struct {
	CheckFrom *CheckFrom `json:"check_from"`
	DownRule  string     `json:"down_rule"`
}

type scanner interface{ Scan(dest ...any) error }

func (r *Repo) scanMonitor(sc scanner) (Monitor, error) {
	var (
		m                                        Monitor
		typ, sev, state, cfg, sealed             string
		enabled, interval, timeout               int
		since, lastCheck, certNotAfter, cre, upd int64
	)
	err := sc.Scan(&m.ID, &m.Name, &typ, &enabled, &m.HostID, &m.Managed, &interval, &timeout, &m.FailureThreshold, &sev, &cfg,
		&state, &since, &m.Failures, &lastCheck, &m.LastMS, &m.LastError, &certNotAfter, &cre, &upd, &sealed)
	if err != nil {
		return Monitor{}, err
	}
	m.Type, m.Enabled, m.Severity, m.State = Type(typ), enabled != 0, events.Severity(sev), State(state)
	m.Interval, m.Timeout = time.Duration(interval)*time.Second, time.Duration(timeout)*time.Second
	m.StateSince, m.LastCheckAt, m.CertNotAfter = fromMillis(since), fromMillis(lastCheck), fromMillis(certNotAfter)
	m.CreatedAt, m.UpdatedAt = fromMillis(cre), fromMillis(upd)
	var target any
	switch m.Type {
	case TypeHTTP:
		m.HTTP = &HTTPConfig{}
		target = m.HTTP
	case TypeTCP:
		m.TCP = &TCPConfig{}
		target = m.TCP
	case TypePing:
		m.Ping = &PingConfig{}
		target = m.Ping
	case TypeCert:
		m.Cert = &CertConfig{}
		target = m.Cert
	case TypePassive:
		m.Passive = &PassiveConfig{}
		target = m.Passive
	case TypeTraffic:
		m.Traffic = &TrafficConfig{}
		target = m.Traffic
	default:
		return Monitor{}, fmt.Errorf("monitor %s: unknown type %q", m.ID, typ)
	}
	if err := json.Unmarshal([]byte(cfg), target); err != nil {
		return Monitor{}, fmt.Errorf("monitor %s: config: %w", m.ID, err)
	}
	var lc locationConfig
	if err := json.Unmarshal([]byte(cfg), &lc); err != nil {
		return Monitor{}, fmt.Errorf("monitor %s: config: %w", m.ID, err)
	}
	m.CheckFrom, m.DownRule = CheckFrom{Mode: CheckLocal}, cmp.Or(lc.DownRule, DownAll)
	if lc.CheckFrom != nil && lc.CheckFrom.Mode != "" {
		m.CheckFrom = *lc.CheckFrom
	}
	return m, r.openSecrets(&m, sealed)
}

func (r *Repo) ListMonitors(ctx context.Context, q hosts.DBTX) ([]Monitor, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+monitorCols+" FROM uptime_monitors ORDER BY name, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Monitor
	for rows.Next() {
		m, err := r.scanMonitor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *Repo) GetMonitor(ctx context.Context, q hosts.DBTX, id string) (Monitor, error) {
	m, err := r.scanMonitor(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+monitorCols+" FROM uptime_monitors WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return Monitor{}, hosts.ErrNotFound
	}
	return m, err
}

func conflictErr(what string, err error) error {
	return fmt.Errorf("%s: %w (%w)", what, hosts.ErrConflict, err)
}

// CreateMonitor sets ID (when empty), CreatedAt and UpdatedAt. A monitor without state starts pending
// (paused when disabled) with LastMS -1.
func (r *Repo) CreateMonitor(ctx context.Context, q hosts.DBTX, m *Monitor) error {
	if err := newID(&m.ID); err != nil {
		return err
	}
	cfg, err := configJSON(m)
	if err != nil {
		return err
	}
	sealed, err := r.sealSecrets(m)
	if err != nil {
		return err
	}
	now := r.stamp()
	if m.State == "" {
		m.State, m.StateSince, m.LastMS = StatePending, now, -1
		if !m.Enabled {
			m.State = StatePaused
		}
	}
	_, err = r.exec(ctx, q, "INSERT INTO uptime_monitors ("+monitorCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		m.ID, m.Name, string(m.Type), boolInt(m.Enabled), m.HostID, m.Managed, int(m.Interval/time.Second), int(m.Timeout/time.Second),
		m.FailureThreshold, string(m.Severity), cfg, string(m.State), toMillis(m.StateSince), m.Failures, toMillis(m.LastCheckAt),
		m.LastMS, m.LastError, toMillis(m.CertNotAfter), now.UnixMilli(), now.UnixMilli(), sealed)
	if store.IsUniqueViolation(err) {
		return conflictErr("the host already has this default check", err)
	}
	if err != nil {
		return err
	}
	m.CreatedAt, m.UpdatedAt = now, now
	return nil
}

// UpdateMonitor writes the definition columns only; the state columns belong to SaveState.
func (r *Repo) UpdateMonitor(ctx context.Context, q hosts.DBTX, m *Monitor) error {
	cfg, err := configJSON(m)
	if err != nil {
		return err
	}
	sealed, err := r.sealSecrets(m)
	if err != nil {
		return err
	}
	now := r.stamp()
	n, err := r.exec(ctx, q, "UPDATE uptime_monitors SET name = ?, type = ?, enabled = ?, host_id = ?, managed = ?, interval_s = ?, timeout_s = ?, "+
		"failure_threshold = ?, severity = ?, config_json = ?, secrets_sealed = ?, updated_at = ? WHERE id = ?",
		m.Name, string(m.Type), boolInt(m.Enabled), m.HostID, m.Managed, int(m.Interval/time.Second), int(m.Timeout/time.Second),
		m.FailureThreshold, string(m.Severity), cfg, sealed, now.UnixMilli(), m.ID)
	if store.IsUniqueViolation(err) {
		return conflictErr("the host already has this default check", err)
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	m.UpdatedAt = now
	return nil
}

// SaveState writes the state columns of m (state ... cert_not_after) and nothing else.
func (r *Repo) SaveState(ctx context.Context, q hosts.DBTX, m Monitor) error {
	n, err := r.exec(ctx, q, "UPDATE uptime_monitors SET state = ?, state_since = ?, failures = ?, last_check_at = ?, last_ms = ?, last_error = ?, cert_not_after = ? WHERE id = ?",
		string(m.State), toMillis(m.StateSince), m.Failures, toMillis(m.LastCheckAt), m.LastMS, m.LastError, toMillis(m.CertNotAfter), m.ID)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

// deleteChunks deletes the rows that match where (with one monitor_id argument) in chunks of at most 5000.
// key is the column (or column list) that identifies a row of table.
func (r *Repo) deleteChunks(ctx context.Context, q hosts.DBTX, table, key, where string, args ...any) error {
	query := fmt.Sprintf("DELETE FROM %s WHERE %s IN (SELECT %s FROM %s WHERE %s LIMIT %d)", table, rowKey(key), key, table, where, pruneChunk)
	for {
		n, err := r.exec(ctx, q, query, args...)
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
	}
}

func rowKey(key string) string {
	if strings.Contains(key, ",") {
		return "(" + key + ")"
	}
	return key
}

// DeleteMonitor deletes results, hourly rows and incidents in chunks, then the monitor (its status page rows
// follow by cascade).
func (r *Repo) DeleteMonitor(ctx context.Context, q hosts.DBTX, id string) error {
	if err := r.deleteChunks(ctx, q, "uptime_results", "monitor_id, ts", "monitor_id = ?", id); err != nil {
		return err
	}
	if err := r.deleteChunks(ctx, q, "uptime_hourly", "monitor_id, hour", "monitor_id = ?", id); err != nil {
		return err
	}
	if err := r.deleteChunks(ctx, q, "uptime_incidents", "id", "monitor_id = ?", id); err != nil {
		return err
	}
	n, err := r.exec(ctx, q, "DELETE FROM uptime_monitors WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

// ---- results and rollups ----

// Bucket is the sum of the checks of one hour or one local day.
type Bucket struct {
	Start                time.Time
	Checks, Failed, Down int
	AvgMS, MaxMS         int // AvgMS -1 without samples
}

type HourlyDelta struct {
	MonitorID                                   string
	Hour                                        time.Time
	Checks, Failed, Down, MSSum, MSCount, MSMax int
}

func (r *Repo) InsertResults(ctx context.Context, q hosts.DBTX, results []Result) error {
	for len(results) > 0 {
		n := min(len(results), insertChunk)
		args := make([]any, 0, n*7)
		for _, res := range results[:n] {
			args = append(args, res.MonitorID, res.Time.UnixMilli(), boolInt(res.OK), string(res.State), res.MS, res.StatusCode, res.Error)
		}
		query := "INSERT INTO uptime_results (monitor_id, ts, ok, state, ms, status_code, error) VALUES " +
			strings.TrimSuffix(strings.Repeat("(?, ?, ?, ?, ?, ?, ?),", n), ",") + " ON CONFLICT DO NOTHING"
		if _, err := r.exec(ctx, q, query, args...); err != nil {
			return err
		}
		results = results[n:]
	}
	return nil
}

// UpsertHourly adds the deltas to the hourly rows. Deltas of the same monitor and hour are applied one after the other.
func (r *Repo) UpsertHourly(ctx context.Context, q hosts.DBTX, deltas []HourlyDelta) error {
	const query = "INSERT INTO uptime_hourly (monitor_id, hour, checks, failed, down, ms_sum, ms_count, ms_max) VALUES (?, ?, ?, ?, ?, ?, ?, ?) " +
		"ON CONFLICT (monitor_id, hour) DO UPDATE SET checks = uptime_hourly.checks + excluded.checks, failed = uptime_hourly.failed + excluded.failed, " +
		"down = uptime_hourly.down + excluded.down, ms_sum = uptime_hourly.ms_sum + excluded.ms_sum, ms_count = uptime_hourly.ms_count + excluded.ms_count, " +
		"ms_max = CASE WHEN excluded.ms_max > uptime_hourly.ms_max THEN excluded.ms_max ELSE uptime_hourly.ms_max END"
	for _, d := range deltas {
		if _, err := r.exec(ctx, q, query, d.MonitorID, d.Hour.UTC().Truncate(time.Hour).UnixMilli(), d.Checks, d.Failed, d.Down, d.MSSum, d.MSCount, d.MSMax); err != nil {
			return err
		}
	}
	return nil
}

// Uptime returns the percentage of checks in state up per monitor over the hourly rows from the hour that
// contains since. Monitors without checks are absent.
func (r *Repo) Uptime(ctx context.Context, q hosts.DBTX, ids []string, since time.Time) (map[string]float64, error) {
	out := map[string]float64{}
	if len(ids) == 0 {
		return out, nil
	}
	args := append(strArgs(ids), since.UTC().Truncate(time.Hour).UnixMilli())
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT monitor_id, SUM(checks), SUM(down) FROM uptime_hourly WHERE monitor_id IN "+placeholders(len(ids))+
		" AND hour >= ? GROUP BY monitor_id"), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var checks, down int64
		if err := rows.Scan(&id, &checks, &down); err != nil {
			return nil, err
		}
		if checks > 0 {
			out[id] = float64(checks-down) * 100 / float64(checks)
		}
	}
	return out, rows.Err()
}

func newBucket(start time.Time) Bucket { return Bucket{Start: start, AvgMS: -1} }

// Last24 returns 24 hourly buckets per monitor, the oldest first, the last one is the hour that contains now.
func (r *Repo) Last24(ctx context.Context, q hosts.DBTX, ids []string, now time.Time) (map[string][24]Bucket, error) {
	out := map[string][24]Bucket{}
	first := now.UTC().Truncate(time.Hour).Add(-23 * time.Hour)
	for _, id := range ids {
		var arr [24]Bucket
		for i := range arr {
			arr[i] = newBucket(first.Add(time.Duration(i) * time.Hour))
		}
		out[id] = arr
	}
	if len(ids) == 0 {
		return out, nil
	}
	args := append(strArgs(ids), first.UnixMilli())
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT monitor_id, hour, checks, failed, down, ms_sum, ms_count, ms_max FROM uptime_hourly WHERE monitor_id IN "+
		placeholders(len(ids))+" AND hour >= ?"), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		id, hour, b, err := scanHourly(rows)
		if err != nil {
			return nil, err
		}
		i := int(hour.Sub(first) / time.Hour)
		if i < 0 || i > 23 {
			continue
		}
		arr := out[id]
		arr[i] = b
		out[id] = arr
	}
	return out, rows.Err()
}

type hourlyRow struct {
	checks, failed, down, msCount, msMax int
	msSum                                int64
}

func scanHourly(rows *sql.Rows) (string, time.Time, Bucket, error) {
	var (
		id   string
		hour int64
		h    hourlyRow
	)
	if err := rows.Scan(&id, &hour, &h.checks, &h.failed, &h.down, &h.msSum, &h.msCount, &h.msMax); err != nil {
		return "", time.Time{}, Bucket{}, err
	}
	t := time.UnixMilli(hour).UTC()
	b := Bucket{Start: t, Checks: h.checks, Failed: h.failed, Down: h.down, AvgMS: -1, MaxMS: h.msMax}
	if h.msCount > 0 {
		b.AvgMS = int(h.msSum / int64(h.msCount))
	}
	return id, t, b, nil
}

// History returns the hourly rows of one monitor from the hour of from up to (excluding) to, oldest first. With
// daily the hours are grouped into days of loc (Start = local midnight). Hours without checks are absent.
func (r *Repo) History(ctx context.Context, q hosts.DBTX, id string, from, to time.Time, daily bool, loc *time.Location) ([]Bucket, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT monitor_id, hour, checks, failed, down, ms_sum, ms_count, ms_max FROM uptime_hourly "+
		"WHERE monitor_id = ? AND hour >= ? AND hour < ? ORDER BY hour"), id, from.UTC().Truncate(time.Hour).UnixMilli(), to.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var (
		out     []Bucket
		sums    []int64
		counts  []int64
		current time.Time
	)
	for rows.Next() {
		var (
			mid  string
			hour int64
			h    hourlyRow
		)
		if err := rows.Scan(&mid, &hour, &h.checks, &h.failed, &h.down, &h.msSum, &h.msCount, &h.msMax); err != nil {
			return nil, err
		}
		t := time.UnixMilli(hour).UTC()
		if !daily {
			b := Bucket{Start: t, Checks: h.checks, Failed: h.failed, Down: h.down, AvgMS: -1, MaxMS: h.msMax}
			if h.msCount > 0 {
				b.AvgMS = int(h.msSum / int64(h.msCount))
			}
			out = append(out, b)
			continue
		}
		l := t.In(loc)
		day := time.Date(l.Year(), l.Month(), l.Day(), 0, 0, 0, 0, loc)
		if len(out) == 0 || !day.Equal(current) {
			out = append(out, newBucket(day))
			sums, counts = append(sums, 0), append(counts, 0)
			current = day
		}
		i := len(out) - 1
		out[i].Checks += h.checks
		out[i].Failed += h.failed
		out[i].Down += h.down
		out[i].MaxMS = max(out[i].MaxMS, h.msMax)
		sums[i] += h.msSum
		counts[i] += int64(h.msCount)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if daily && counts[i] > 0 {
			out[i].AvgMS = int(sums[i] / counts[i])
		}
	}
	return out, nil
}

// Results returns the stored checks of one monitor in [from, to), newest first. limit is clamped to 1..5000.
func (r *Repo) Results(ctx context.Context, q hosts.DBTX, id string, from, to time.Time, limit int) ([]Result, error) {
	limit = min(max(limit, 1), maxResultRows)
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT monitor_id, ts, ok, state, ms, status_code, error FROM uptime_results "+
		"WHERE monitor_id = ? AND ts >= ? AND ts < ? ORDER BY ts DESC LIMIT ?"), id, from.UnixMilli(), to.UnixMilli(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Result
	for rows.Next() {
		var (
			res   Result
			ts    int64
			ok    int
			state string
		)
		if err := rows.Scan(&res.MonitorID, &ts, &ok, &state, &res.MS, &res.StatusCode, &res.Error); err != nil {
			return nil, err
		}
		res.Time, res.OK, res.State = time.UnixMilli(ts).UTC(), ok != 0, State(state)
		out = append(out, res)
	}
	return out, rows.Err()
}

// ---- incidents ----

type IncidentFilter struct {
	MonitorIDs []string // nil = all
	OpenOnly   bool
	EndedAfter time.Time // non-zero: only open incidents and those that ended at or after this time
	Limit      int       // clamped to 1..500, default 100
	Cursor     *audit.Cursor
}

// Cursor points just after i in the list order (started_at DESC, id DESC).
func (i Incident) Cursor() audit.Cursor { return audit.Cursor{TS: i.StartedAt.UnixMilli(), ID: i.ID} }

const incidentCols = "id, monitor_id, started_at, ended_at, cause, notified"

func scanIncident(sc scanner) (Incident, error) {
	var (
		i              Incident
		started, ended int64
		notified       int
	)
	if err := sc.Scan(&i.ID, &i.MonitorID, &started, &ended, &i.Cause, &notified); err != nil {
		return Incident{}, err
	}
	i.StartedAt, i.EndedAt, i.Notified = fromMillis(started), fromMillis(ended), notified != 0
	return i, nil
}

// OpenIncident sets ID when empty.
func (r *Repo) OpenIncident(ctx context.Context, q hosts.DBTX, i *Incident) error {
	if err := newID(&i.ID); err != nil {
		return err
	}
	if i.StartedAt.IsZero() {
		i.StartedAt = r.stamp()
	}
	_, err := r.exec(ctx, q, "INSERT INTO uptime_incidents ("+incidentCols+") VALUES (?, ?, ?, ?, ?, ?)",
		i.ID, i.MonitorID, i.StartedAt.UnixMilli(), toMillis(i.EndedAt), i.Cause, boolInt(i.Notified))
	return err
}

func (r *Repo) CloseIncident(ctx context.Context, q hosts.DBTX, id string, at time.Time) error {
	n, err := r.exec(ctx, q, "UPDATE uptime_incidents SET ended_at = ? WHERE id = ?", at.UnixMilli(), id)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

func (r *Repo) MarkNotified(ctx context.Context, q hosts.DBTX, id string) error {
	n, err := r.exec(ctx, q, "UPDATE uptime_incidents SET notified = 1 WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

func (r *Repo) OpenIncidents(ctx context.Context, q hosts.DBTX) ([]Incident, error) {
	return r.ListIncidents(ctx, q, IncidentFilter{OpenOnly: true, Limit: maxListLimit})
}

func (r *Repo) ListIncidents(ctx context.Context, q hosts.DBTX, f IncidentFilter) ([]Incident, error) {
	var (
		where []string
		args  []any
	)
	if f.MonitorIDs != nil {
		if len(f.MonitorIDs) == 0 {
			return nil, nil
		}
		where = append(where, "monitor_id IN "+placeholders(len(f.MonitorIDs)))
		args = append(args, strArgs(f.MonitorIDs)...)
	}
	if f.OpenOnly {
		where = append(where, "ended_at = 0")
	}
	if !f.EndedAfter.IsZero() {
		where = append(where, "(ended_at = 0 OR ended_at >= ?)")
		args = append(args, f.EndedAfter.UnixMilli())
	}
	if f.Cursor != nil {
		where = append(where, "(started_at < ? OR (started_at = ? AND id < ?))")
		args = append(args, f.Cursor.TS, f.Cursor.TS, f.Cursor.ID)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, maxListLimit)
	query := "SELECT " + incidentCols + " FROM uptime_incidents"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY started_at DESC, id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := q.QueryContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		i, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// ---- status pages ----

const pageCols = "id, name, host_id, title, description, history_days, hide_paused, created_at, updated_at"

func scanPage(sc scanner) (StatusPage, error) {
	var (
		p              StatusPage
		hide, cre, upd int64
	)
	if err := sc.Scan(&p.ID, &p.Name, &p.HostID, &p.Title, &p.Description, &p.HistoryDays, &hide, &cre, &upd); err != nil {
		return StatusPage{}, err
	}
	p.HidePaused = hide != 0
	p.CreatedAt, p.UpdatedAt = fromMillis(cre), fromMillis(upd)
	return p, nil
}

// loadPageMonitors fills Monitors of the pages (ordered by position).
func (r *Repo) loadPageMonitors(ctx context.Context, q hosts.DBTX, pages []StatusPage) error {
	if len(pages) == 0 {
		return nil
	}
	idx := map[string]int{}
	for i, p := range pages {
		idx[p.ID] = i
	}
	rows, err := q.QueryContext(ctx, "SELECT page_id, monitor_id, label, position FROM status_page_monitors ORDER BY page_id, position")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var pid string
		var m StatusPageMonitor
		if err := rows.Scan(&pid, &m.MonitorID, &m.Label, &m.pos); err != nil {
			return err
		}
		if i, ok := idx[pid]; ok {
			pages[i].Monitors = append(pages[i].Monitors, m)
		}
	}
	return rows.Err()
}

func (r *Repo) ListStatusPages(ctx context.Context, q hosts.DBTX) ([]StatusPage, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+pageCols+" FROM status_pages ORDER BY name, id")
	if err != nil {
		return nil, err
	}
	var out []StatusPage
	for rows.Next() {
		p, err := scanPage(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, p)
	}
	err = rows.Err()
	rows.Close() // the monitor query below needs the connection (SQLite has one)
	if err != nil {
		return nil, err
	}
	return out, r.loadPageMonitors(ctx, q, out)
}

func (r *Repo) getPage(ctx context.Context, q hosts.DBTX, where string, arg any) (StatusPage, error) {
	p, err := scanPage(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+pageCols+" FROM status_pages WHERE "+where+" = ?"), arg))
	if errors.Is(err, sql.ErrNoRows) {
		return StatusPage{}, hosts.ErrNotFound
	}
	if err != nil {
		return StatusPage{}, err
	}
	pages := []StatusPage{p}
	if err := r.loadPageMonitors(ctx, q, pages); err != nil {
		return StatusPage{}, err
	}
	return pages[0], nil
}

func (r *Repo) GetStatusPage(ctx context.Context, q hosts.DBTX, id string) (StatusPage, error) {
	return r.getPage(ctx, q, "id", id)
}

// StatusPageByHost returns the page bound to hostID (hosts.ErrNotFound when none).
func (r *Repo) StatusPageByHost(ctx context.Context, q hosts.DBTX, hostID string) (StatusPage, error) {
	if hostID == "" {
		return StatusPage{}, hosts.ErrNotFound
	}
	return r.getPage(ctx, q, "host_id", hostID)
}

// pageConflict maps a unique violation to ErrNameTaken (name) or hosts.ErrConflict (host already has a page).
func pageConflict(err error) error {
	if !store.IsUniqueViolation(err) {
		return err
	}
	msg := err.Error()
	if strings.Contains(msg, "host_id") || strings.Contains(msg, "status_pages_host_idx") {
		return conflictErr("the host already has a status page", err)
	}
	return hosts.ErrNameTaken
}

// writePageMonitors writes the local entries of p at their index in p.Monitors (remote entries are stored through
// PageExtras with their index).
func (r *Repo) writePageMonitors(ctx context.Context, q hosts.DBTX, p *StatusPage) error {
	for i, m := range p.Monitors {
		if m.Remote() {
			continue
		}
		if _, err := r.exec(ctx, q, "INSERT INTO status_page_monitors (page_id, monitor_id, label, position) VALUES (?, ?, ?, ?)", p.ID, m.MonitorID, m.Label, i); err != nil {
			return err
		}
	}
	return nil
}

func (r *Repo) CreateStatusPage(ctx context.Context, q hosts.DBTX, p *StatusPage) error {
	if err := newID(&p.ID); err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "INSERT INTO status_pages ("+pageCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		p.ID, p.Name, p.HostID, p.Title, p.Description, p.HistoryDays, boolInt(p.HidePaused), now.UnixMilli(), now.UnixMilli()); err != nil {
		return pageConflict(err)
	}
	if err := r.writePageMonitors(ctx, q, p); err != nil {
		return err
	}
	p.CreatedAt, p.UpdatedAt = now, now
	return nil
}

// UpdateStatusPage rewrites the page and its monitor rows.
func (r *Repo) UpdateStatusPage(ctx context.Context, q hosts.DBTX, p *StatusPage) error {
	var created int64
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT created_at FROM status_pages WHERE id = ?"), p.ID).Scan(&created)
	if errors.Is(err, sql.ErrNoRows) {
		return hosts.ErrNotFound
	}
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "UPDATE status_pages SET name = ?, host_id = ?, title = ?, description = ?, history_days = ?, hide_paused = ?, updated_at = ? WHERE id = ?",
		p.Name, p.HostID, p.Title, p.Description, p.HistoryDays, boolInt(p.HidePaused), now.UnixMilli(), p.ID); err != nil {
		return pageConflict(err)
	}
	if _, err := r.exec(ctx, q, "DELETE FROM status_page_monitors WHERE page_id = ?", p.ID); err != nil {
		return err
	}
	if err := r.writePageMonitors(ctx, q, p); err != nil {
		return err
	}
	p.CreatedAt, p.UpdatedAt = fromMillis(created), now
	return nil
}

// ClearStatusPageHost unbinds the page from its host (the page becomes a draft); its monitor rows stay as stored.
func (r *Repo) ClearStatusPageHost(ctx context.Context, q hosts.DBTX, id string) error {
	_, err := r.exec(ctx, q, "UPDATE status_pages SET host_id = ?, updated_at = ? WHERE id = ?", "", r.stamp().UnixMilli(), id)
	return err
}

func (r *Repo) DeleteStatusPage(ctx context.Context, q hosts.DBTX, id string) error {
	n, err := r.exec(ctx, q, "DELETE FROM status_pages WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

// ---- maintenance and settings ----

// Prune deletes raw results older than resultsBefore, hourly rows older than hourlyBefore and closed incidents
// that ended before hourlyBefore, in chunks of at most 5000 rows. It returns the number of deleted rows.
func (r *Repo) Prune(ctx context.Context, resultsBefore, hourlyBefore time.Time) (int64, error) {
	var total int64
	for _, p := range []struct {
		table, key, where string
		arg               int64
	}{
		{"uptime_results", "monitor_id, ts", "ts < ?", resultsBefore.UnixMilli()},
		{"uptime_hourly", "monitor_id, hour", "hour < ?", hourlyBefore.UnixMilli()},
		{"uptime_incidents", "id", "ended_at > 0 AND ended_at < ?", hourlyBefore.UnixMilli()},
	} {
		query := fmt.Sprintf("DELETE FROM %s WHERE %s IN (SELECT %s FROM %s WHERE %s LIMIT %d)", p.table, rowKey(p.key), p.key, p.table, p.where, pruneChunk)
		for {
			n, err := r.exec(ctx, r.s.DB, query, p.arg)
			if err != nil {
				return total, err
			}
			total += n
			if n == 0 {
				break
			}
		}
	}
	return total, nil
}

// LoadSettings returns the stored settings; a missing key gives the defaults.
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
		return Settings{}, fmt.Errorf("uptime settings: %w", err)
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
