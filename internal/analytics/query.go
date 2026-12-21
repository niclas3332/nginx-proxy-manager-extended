package analytics

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	queryTimeout    = 15 * time.Second
	minuteMS        = 60000
	hourMS          = 3600000
	seriesMax       = 10 // series per timeseries before "other"
	topDefault      = 10
	topMax          = 100
	requestsDefault = 100
	requestsMax     = 500
	maxBuckets      = 5000 // points per timeseries series
)

var (
	// ErrOutsideRawRetention: the answer needs raw rows, but the range starts
	// before now - raw_retention_days.
	ErrOutsideRawRetention = errors.New("range outside raw retention")
	// ErrRangeTooLong: a timeseries would have more than 5000 buckets.
	ErrRangeTooLong = errors.New("range too long for this step")
	// ErrQueryTimeout: a query ran longer than 15 s.
	ErrQueryTimeout = errors.New("analytics query timed out")
)

// Filter selects the requests of a query. From is inclusive, To exclusive.
type Filter struct {
	From, To time.Time
	HostIDs  []string // nil = all hosts incl. default server; non-nil = only these
	Host     string   // one host ID; "_" = default server; "" = any
	Domain   string   // an_domains.name; "_" = default server
	Country  string
	// StatusClass 1..5 (1xx..5xx); 0 = any.
	StatusClass int
	Bots        string // include (default) | exclude | only
	Raw         RawFilter
	// Conds are ANDed with each other and with the filters above. domain conditions and country, status_class
	// and bot conditions apply to daily data too; every other condition needs raw rows.
	Conds []Cond
	// Traffic are the traffic classes (TrafficRemote … TrafficHoneypot) to count; nil = every class. Every table
	// holds the class (raw rows, rollups, daily visitors and top lists), so it never forces raw rows.
	Traffic []int
}

// Hidden reports whether f leaves out some traffic class (the answers' hidden flag).
func (f Filter) Hidden() bool { return f.Traffic != nil }

// RawFilter holds the filters only raw rows can apply ("" and 0 = any). A
// query with one of them reads raw rows for the whole range.
type RawFilter struct {
	Path, ReferrerDomain, Browser, OS, Device string
	IP                                        string // full IP or CIDR as stored; never matches rows without IP
	ASN                                       int64
	Status                                    int // status code 100..599
}

// NeedsRaw reports whether f has a filter only raw rows can apply.
func (f Filter) NeedsRaw() bool {
	return f.Raw != RawFilter{} || slices.ContainsFunc(f.Conds, Cond.rawOnly)
}

// errRawFilters is returned when a raw-only filter is used outside the raw retention.
var errRawFilters = fmt.Errorf("%w: the path, referrer_domain, browser, os, device, asn, ip and status filters and conditions on "+
	"other fields than domain, country, status_class, bot, blocked and rule need raw rows", ErrOutsideRawRetention)

func (f Filter) validate() error {
	if !f.From.Before(f.To) {
		return &hosts.ValidationError{Field: "to", Reason: "must be after from"}
	}
	if f.StatusClass < 0 || f.StatusClass > 5 {
		return &hosts.ValidationError{Field: "status_class", Reason: "must be between 1 and 5"}
	}
	switch f.Bots {
	case "", "include", "exclude", "only":
	default:
		return &hosts.ValidationError{Field: "bots", Reason: "must be include, exclude or only"}
	}
	if f.Raw.ASN < 0 {
		return &hosts.ValidationError{Field: "asn", Reason: "must be 1 or more"}
	}
	if f.Raw.Status != 0 && (f.Raw.Status < 100 || f.Raw.Status > 599) {
		return &hosts.ValidationError{Field: "status", Reason: "must be between 100 and 599"}
	}
	for _, c := range f.Traffic {
		if c < TrafficRemote || c > TrafficHoneypot {
			return &hosts.ValidationError{Field: "traffic", Reason: "unknown traffic class"}
		}
	}
	if len(f.Conds) > MaxConds {
		return &hosts.ValidationError{Field: "filter", Reason: fmt.Sprintf("at most %d conditions", MaxConds)}
	}
	for i, c := range f.Conds {
		if err := c.Validate(); err != nil {
			return indexCondErr(i, err)
		}
	}
	return nil
}

// Match reports whether r passes every filter of f except From and To, with
// the same rules as the SQL on raw rows (used by the live stream).
func (f Filter) Match(r RequestRow) bool {
	host := storedHostID(r.HostID)
	rf := f.Raw
	switch {
	case f.HostIDs != nil && !slices.Contains(f.HostIDs, host),
		f.Host != "" && storedHostID(f.Host) != host,
		f.Domain != "" && f.Domain != r.Domain,
		f.Country != "" && f.Country != r.Country,
		f.StatusClass != 0 && f.StatusClass != StatusClass(r.Status),
		f.Bots == "exclude" && r.Bot,
		f.Bots == "only" && !r.Bot,
		f.Traffic != nil && !slices.Contains(f.Traffic, trafficClass(r.Traffic)),
		rf.Path != "" && rf.Path != r.Path,
		rf.ReferrerDomain != "" && rf.ReferrerDomain != r.ReferrerDomain,
		rf.Browser != "" && rf.Browser != r.Browser,
		rf.OS != "" && rf.OS != r.OS,
		rf.Device != "" && rf.Device != r.Device,
		rf.ASN != 0 && rf.ASN != r.ASN,
		rf.IP != "" && (r.IPState == "none" || rf.IP != r.IP),
		rf.Status != 0 && rf.Status != r.Status:
		return false
	}
	for _, c := range f.Conds {
		if !c.match(r) {
			return false
		}
	}
	return true
}

// onlyHostFilters reports whether f has no country, status class, bot or
// raw-only filter: the daily visitors and top lists can only filter by host
// and domain.
func (f Filter) onlyHostFilters() bool {
	return f.Country == "" && f.StatusClass == 0 && (f.Bots == "" || f.Bots == "include") && !f.NeedsRaw() &&
		!slices.ContainsFunc(f.Conds, func(c Cond) bool { return c.Field != "domain" })
}

// Query answers analytics queries on the reader pool. Every call has a 15 s
// timeout (ErrQueryTimeout). Validation errors are *hosts.ValidationError.
type Query struct {
	db       *DB
	now      func() time.Time
	settings func() Settings
	timeout  time.Duration
}

func NewQuery(db *DB, now func() time.Time, settings func() Settings) *Query {
	if now == nil {
		now = time.Now
	}
	if settings == nil {
		settings = DefaultSettings
	}
	return &Query{db: db, now: now, settings: settings, timeout: queryTimeout}
}

// Totals are the KPIs of a range.
type Totals struct {
	Requests, BytesOut, BytesIn int64
	// Visitors: non-bot visitors, the sum of the closed days' visitors plus
	// the distinct visitor hashes of the raw rows of the rest of the range.
	// With a country, status class or bot filter only raw rows count; nil
	// when the range then starts before the raw retention. With a raw-only
	// filter: the distinct visitor hashes of the raw rows of the range.
	Visitors  *int64
	ErrorRate float64 // 5xx / requests
	// AvgResponseMS is the average over the timed requests: long-lived ones (WebSocket, server-sent events) are left
	// out. 0 without timed requests.
	AvgResponseMS float64
}

// Summary holds the totals of the range and, with compare, of the range of
// the same length right before it.
type Summary struct {
	Totals
	Previous *Totals
}

// Point is one bucket of a series. T is the bucket start (unix ms).
type Point struct {
	T, Requests, BytesOut, Errors int64
	AvgResponseMS                 float64 // over the timed requests (without long-lived ones)
	TimedRequests                 int64   // requests that are not long-lived: the weight of AvgResponseMS
}

type Series struct {
	Key    string
	Points []Point
}

// Timeseries: Step is minute, hour or day.
type Timeseries struct {
	Step   string
	Series []Series
}

type TopItem struct {
	Key, Label    string
	Requests      int64
	Visitors      *int64
	AvgResponseMS *float64
}

// Top: Source is raw (only raw rows), daily (only whole closed days) or mixed.
type Top struct {
	Dimension, Source string
	Items             []TopItem
}

// RequestRow is one raw request with dictionary IDs resolved. It never
// contains the visitor hash; IP is "" unless the row keeps an IP.
type RequestRow struct {
	ID, TS                                   int64
	HostID, Domain, Method, Path, Query      string
	Status                                   int
	Proto                                    string
	BytesOut, BytesIn, RequestMS, UpstreamMS int64
	UpstreamAddr                             string
	UpstreamStatus                           int
	UpstreamError                            bool
	IP, IPState                              string // IPState: full | truncated | none
	IPAnonAt                                 int64
	Country, Region, City                    string
	ASN                                      int64
	ASNOrg                                   string
	UserAgent, Browser, OS, Device           string
	Bot                                      bool
	Referrer, ReferrerDomain                 string
	TLS, Cache, RequestID, CFRay             string
	LongLived                                bool // WebSocket or server-sent events: RequestMS is how long it stayed open
	// Traffic is the traffic class name (remote, special, own, check, honeypot); Blocked the block class name and
	// Rule the scanner rule ID ("" for none).
	Traffic, Blocked, Rule string
}

type Page struct {
	Items      []RequestRow
	NextCursor string
}

// TopDimensions are the dimensions of Top.
var TopDimensions = []string{"domains", "paths", "referrers", "browsers", "os", "devices", "countries", "asns", "status", "ips", "slowest_paths", "bots"}

// GroupBys are the group_by values of Timeseries.
var GroupBys = []string{"none", "host", "domain", "country", "status_class"}

// run calls fn with the query timeout and turns its expiry into ErrQueryTimeout.
func (q *Query) run(ctx context.Context, fn func(ctx context.Context) error) error {
	qctx, cancel := context.WithTimeout(ctx, q.timeout)
	defer cancel()
	err := fn(qctx)
	if err != nil && ctx.Err() == nil && errors.Is(qctx.Err(), context.DeadlineExceeded) {
		return ErrQueryTimeout
	}
	return err
}

// each runs query on the reader and calls scan for every row.
func (q *Query) each(ctx context.Context, query string, args []any, scan func(*sql.Rows) error) error {
	rs, err := q.db.R.QueryContext(ctx, q.db.Rebind(query), args...)
	if err != nil {
		return err
	}
	for rs.Next() {
		if err := scan(rs); err != nil {
			_ = rs.Close()
			return err
		}
	}
	return errors.Join(rs.Err(), rs.Close())
}

// rawStart is the first ms inside the raw retention.
func (q *Query) rawStart() int64 {
	return q.now().UnixMilli() - int64(q.settings().RawRetentionDays)*dayMS
}

// inRaw reports whether from is inside the raw retention.
func (q *Query) inRaw(from time.Time) bool { return from.UnixMilli() >= q.rawStart() }

// InRaw reports whether from is inside the raw retention (now - raw_retention_days or later).
func (q *Query) InRaw(from time.Time) bool { return q.inRaw(from) }

// span is the range [from, to) in unix ms.
type span struct{ from, to int64 }

func (s span) empty() bool { return s.from >= s.to }

// closedEnd returns the first ms after the last closed UTC day (an_kv
// rollup:closed_day), or 0 when no day is closed.
func (q *Query) closedEnd(ctx context.Context) (int64, error) {
	var v string
	err := q.db.R.QueryRowContext(ctx, q.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), kvClosedDay).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", kvClosedDay, err)
	}
	d, err := time.Parse(time.DateOnly, v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", kvClosedDay, err)
	}
	return d.UnixMilli() + dayMS, nil
}

// parts splits [from, to) into the whole closed UTC days (days), read from
// an_visitors_day, an_top_day and an_rollup_day, and the rest (raw), read from
// raw rows. A first or last day that is only partly in the range but before
// the raw retention is taken whole from the daily tables, because its raw
// rows may be deleted. days is empty when the range holds no closed day; raw
// is then the whole range.
func (q *Query) parts(ctx context.Context, from, to int64) (days span, raw []span, err error) {
	closed, err := q.closedEnd(ctx)
	if err != nil {
		return span{}, nil, err
	}
	rawStart := q.rawStart()
	days.from = alignDown(from+dayMS-1, dayMS)
	if from < rawStart {
		days.from = alignDown(from, dayMS)
	}
	days.to = alignDown(to, dayMS)
	if to <= rawStart {
		days.to = alignDown(to+dayMS-1, dayMS)
	}
	days.to = min(days.to, closed)
	if days.empty() {
		return span{}, []span{{from, to}}, nil
	}
	if from < days.from {
		raw = append(raw, span{from, days.from})
	}
	if days.to < to {
		raw = append(raw, span{days.to, to})
	}
	return days, raw, nil
}

// step picks the rollup table: minute if the range is at most 48 h and
// starts in the last 7 days, hour if it is at most 90 days and starts in the
// last 365 days, else day.
func (q *Query) step(f Filter) (name, table string, size int64) {
	r, now := f.To.Sub(f.From), q.now()
	switch {
	case r <= 48*time.Hour && !f.From.Before(now.Add(-7*24*time.Hour)):
		return "minute", "an_rollup_minute", minuteMS
	case r <= 90*24*time.Hour && !f.From.Before(now.Add(-365*24*time.Hour)):
		return "hour", "an_rollup_hour", hourMS
	}
	return "day", "an_rollup_day", dayMS
}

// alignDown returns the start of the bucket of size that contains ms.
func alignDown(ms, size int64) int64 {
	m := ms % size
	if m < 0 {
		m += size
	}
	return ms - m
}

type where struct {
	parts []string
	args  []any
	pg    bool // Postgres: the ip condition uses inet instead of npme_ip_in
}

// newWhere returns an empty where for the dialect of the database.
func (q *Query) newWhere() where { return where{pg: q.db.Dialect == config.DriverPostgres} }

func (w *where) add(cond string, args ...any) {
	w.parts = append(w.parts, cond)
	w.args = append(w.args, args...)
}

func (w *where) String() string { return strings.Join(w.parts, " AND ") }

// scope adds the range [from, to) on timeCol and the host, domain and traffic
// filters. p is the table alias with its dot, or "".
func scope(w *where, f Filter, p, timeCol string, from, to int64) {
	w.add(p+timeCol+" >= ? AND "+p+timeCol+" < ?", from, to)
	if f.HostIDs != nil {
		if len(f.HostIDs) == 0 {
			w.add("1 = 0")
		} else {
			args := make([]any, len(f.HostIDs))
			for i, id := range f.HostIDs {
				args[i] = id
			}
			w.add(p+"host_id IN ("+strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")+")", args...)
		}
	}
	if f.Host != "" {
		w.add(p+"host_id = ?", storedHostID(f.Host))
	}
	if f.Domain != "" {
		w.add(p+"domain_id IN (SELECT id FROM an_domains WHERE name = ?)", f.Domain)
	}
	if f.Traffic != nil {
		if len(f.Traffic) == 0 {
			w.add("1 = 0")
		} else {
			args := make([]any, len(f.Traffic))
			for i, c := range f.Traffic {
				args[i] = c
			}
			w.add(p+"traffic IN ("+placeholders(len(args))+")", args...)
		}
	}
	for _, c := range f.Conds {
		if c.Field == "domain" {
			e, args := c.sqlExpr(p, "", w.pg)
			w.add(e, args...)
		}
	}
}

// dims adds the country, status class and bot filters. statusClass is the
// status class expression of the table.
func dims(w *where, f Filter, p, statusClass string) {
	if f.Country != "" {
		w.add(p+"country = ?", f.Country)
	}
	if f.StatusClass != 0 {
		w.add(statusClass+" = ?", f.StatusClass)
	}
	switch f.Bots {
	case "exclude":
		w.add(p + "bot = 0")
	case "only":
		w.add(p + "bot = 1")
	}
	for _, c := range f.Conds {
		switch c.Field {
		case "country", "status_class", "bot", "blocked", "rule":
			e, args := c.sqlExpr(p, statusClass, w.pg)
			w.add(e, args...)
		}
	}
}

// rawScope adds the range [from, to) on ts and every filter of f for raw rows
// of an_requests. p is the table alias with its dot, or "".
func rawScope(w *where, f Filter, p string, from, to int64) {
	scope(w, f, p, "ts", from, to)
	dims(w, f, p, rawStatusClass(p))
	rf := f.Raw
	if rf.Path != "" {
		w.add(p+"path_id IN (SELECT id FROM an_paths WHERE hash = ? AND path = ?)", textHash(rf.Path), rf.Path)
	}
	if rf.ReferrerDomain != "" {
		w.add(p+"referrer_id IN (SELECT id FROM an_referrers WHERE domain = ?)", rf.ReferrerDomain)
	}
	var agent where
	if rf.Browser != "" {
		agent.add("browser = ?", rf.Browser)
	}
	if rf.OS != "" {
		agent.add("os = ?", rf.OS)
	}
	if rf.Device != "" {
		agent.add("device = ?", rf.Device)
	}
	if len(agent.parts) > 0 {
		w.add(p+"agent_id IN (SELECT id FROM an_agents WHERE "+agent.String()+")", agent.args...)
	}
	if rf.ASN != 0 {
		w.add(p+"asn = ?", rf.ASN)
	}
	if rf.IP != "" {
		w.add(p+"ip = ? AND "+p+"ip_state < 2", rf.IP)
	}
	if rf.Status != 0 {
		w.add(p+"status = ?", rf.Status)
	}
	for _, c := range f.Conds {
		if c.rawOnly() {
			e, args := c.sqlExpr(p, rawStatusClass(p), w.pg)
			w.add(e, args...)
		}
	}
}

func rawStatusClass(p string) string {
	return "CASE WHEN " + p + "status BETWEEN 100 AND 599 THEN " + p + "status / 100 ELSE 0 END"
}

// timedMS is the request time of a raw row for averages: 0 for a long-lived row (WebSocket, server-sent events).
func timedMS(p string) string {
	return "CASE WHEN " + p + "long_lived = 0 THEN " + p + "request_ms ELSE 0 END"
}

// timedOne is 1 for a raw row that counts in averages (not long-lived), else 0.
func timedOne(p string) string { return "CASE WHEN " + p + "long_lived = 0 THEN 1 ELSE 0 END" }

// storedHostID maps the API host ID "_" (default server) to the stored "".
func storedHostID(id string) string {
	if id == "_" {
		return ""
	}
	return id
}

func apiHostID(id string) string {
	if id == "" {
		return "_"
	}
	return id
}

func statusClassKey(c string) string {
	if c >= "1" && c <= "5" && len(c) == 1 {
		return c + "xx"
	}
	return "other"
}

// Summary returns the totals of f from the rollups and, with compare, of the
// range of the same length right before it. Both ranges use the step of f;
// the range starts at From aligned down to the step, so the previous range
// ends exactly where the current one starts. With a raw-only filter both
// ranges read raw rows: a range starting before the raw retention returns
// ErrOutsideRawRetention; with compare, a previous range starting before it
// leaves Previous nil.
func (q *Query) Summary(ctx context.Context, f Filter, compare bool) (Summary, error) {
	if err := f.validate(); err != nil {
		return Summary{}, err
	}
	raw := f.NeedsRaw()
	if raw && !q.inRaw(f.From) {
		return Summary{}, errRawFilters
	}
	_, table, size := q.step(f)
	from, to := alignDown(f.From.UnixMilli(), size), f.To.UnixMilli()
	totals := func(ctx context.Context, from, to int64) (Totals, error) {
		if raw {
			return q.rawTotals(ctx, f, from, to)
		}
		return q.totals(ctx, f, table, from, to)
	}
	var s Summary
	err := q.run(ctx, func(ctx context.Context) error {
		var err error
		if s.Totals, err = totals(ctx, from, to); err != nil {
			return err
		}
		prevFrom := from - (to - from)
		if compare && (!raw || q.inRaw(time.UnixMilli(prevFrom))) {
			prev, err := totals(ctx, prevFrom, from)
			if err != nil {
				return err
			}
			s.Previous = &prev
		}
		return nil
	})
	return s, err
}

// totals sums table over the buckets in [from, to); the raw visitors use the same bounds.
func (q *Query) totals(ctx context.Context, f Filter, table string, from, to int64) (Totals, error) {
	w := q.newWhere()
	scope(&w, f, "", "bucket", from, to)
	dims(&w, f, "", "status_class")
	var t Totals
	var timeSum, timed, errs int64
	err := q.db.R.QueryRowContext(ctx, q.db.Rebind(`SELECT COALESCE(SUM(requests), 0), COALESCE(SUM(bytes_out), 0),
	COALESCE(SUM(bytes_in), 0), COALESCE(SUM(time_sum_ms), 0), COALESCE(SUM(requests - long_lived), 0),
	COALESCE(SUM(CASE WHEN status_class = 5 THEN requests ELSE 0 END), 0)
FROM `+table+` WHERE `+w.String()), w.args...).Scan(&t.Requests, &t.BytesOut, &t.BytesIn, &timeSum, &timed, &errs)
	if err != nil {
		return Totals{}, fmt.Errorf("totals: %w", err)
	}
	if t.Requests > 0 {
		t.ErrorRate = float64(errs) / float64(t.Requests)
	}
	if timed > 0 {
		t.AvgResponseMS = float64(timeSum) / float64(timed)
	}
	if t.Visitors, err = q.visitors(ctx, f, from, to); err != nil {
		return Totals{}, err
	}
	return t, nil
}

// rawTotals sums the raw rows of [from, to); visitors are the distinct
// visitor hashes of the non-bot rows.
func (q *Query) rawTotals(ctx context.Context, f Filter, from, to int64) (Totals, error) {
	w := q.newWhere()
	rawScope(&w, f, "", from, to)
	var t Totals
	var timeSum, timed, errs, visitors int64
	err := q.db.R.QueryRowContext(ctx, q.db.Rebind(`SELECT COUNT(*), COALESCE(SUM(bytes_out), 0), COALESCE(SUM(bytes_in), 0),
	COALESCE(SUM(`+timedMS("")+`), 0), COALESCE(SUM(`+timedOne("")+`), 0),
	COALESCE(SUM(CASE WHEN status BETWEEN 500 AND 599 THEN 1 ELSE 0 END), 0), COUNT(DISTINCT CASE WHEN bot = 0 THEN visitor END)
FROM an_requests WHERE `+w.String()), w.args...).Scan(&t.Requests, &t.BytesOut, &t.BytesIn, &timeSum, &timed, &errs, &visitors)
	if err != nil {
		return Totals{}, fmt.Errorf("raw totals: %w", err)
	}
	if t.Requests > 0 {
		t.ErrorRate = float64(errs) / float64(t.Requests)
	}
	if timed > 0 {
		t.AvgResponseMS = float64(timeSum) / float64(timed)
	}
	t.Visitors = &visitors
	return t, nil
}

// visitors counts the non-bot visitors of [from, to). With only host and
// domain filters it sums an_visitors_day for the whole closed days and counts
// distinct visitors in the raw rows of the rest (the visitor hash changes
// every UTC day, so the parts add up). With country, status or bot filters it
// counts the raw rows of the whole range when from is inside the raw
// retention, else it returns nil.
func (q *Query) visitors(ctx context.Context, f Filter, from, to int64) (*int64, error) {
	raw := []span{{from, to}}
	var n int64
	if f.onlyHostFilters() {
		var days span
		var err error
		if days, raw, err = q.parts(ctx, from, to); err != nil {
			return nil, fmt.Errorf("visitors: %w", err)
		}
		if !days.empty() {
			w := q.newWhere()
			scope(&w, f, "", "day", days.from, days.to)
			if err := q.db.R.QueryRowContext(ctx, q.db.Rebind("SELECT COALESCE(SUM(visitors), 0) FROM an_visitors_day WHERE "+w.String()),
				w.args...).Scan(&n); err != nil {
				return nil, fmt.Errorf("visitors: %w", err)
			}
		}
	} else if !q.inRaw(time.UnixMilli(from)) {
		return nil, nil
	}
	for _, p := range raw {
		w := q.newWhere()
		rawScope(&w, f, "", p.from, p.to)
		w.add("bot = 0")
		var c int64
		if err := q.db.R.QueryRowContext(ctx, q.db.Rebind("SELECT COUNT(DISTINCT visitor) FROM an_requests WHERE "+w.String()),
			w.args...).Scan(&c); err != nil {
			return nil, fmt.Errorf("visitors: %w", err)
		}
		n += c
	}
	return &n, nil
}

// Timeseries returns every bucket from From aligned down to the step up to To
// (buckets without requests are zero), grouped by none | host | domain |
// country | status_class. The 10 keys with the most requests get their own
// series, the rest is merged into "other". group_by none always has the series
// "all"; the other groupings have one series per key with requests. More than
// 5000 buckets return ErrRangeTooLong. With a raw-only filter the buckets are
// built from raw rows with the same step and alignment; a range starting
// before the raw retention then returns ErrOutsideRawRetention.
func (q *Query) Timeseries(ctx context.Context, f Filter, groupBy string) (Timeseries, error) {
	if err := f.validate(); err != nil {
		return Timeseries{}, err
	}
	if groupBy == "" {
		groupBy = "none"
	}
	raw := f.NeedsRaw()
	statusClass := "r.status_class"
	if raw {
		statusClass = rawStatusClass("r.")
	}
	var key, join string
	switch groupBy {
	case "none":
		key = "'all'"
	case "host":
		key = "r.host_id"
	case "domain":
		key, join = "x.name", " JOIN an_domains x ON x.id = r.domain_id"
	case "country":
		key = "r.country"
	case "status_class":
		key = "CAST(" + statusClass + " AS TEXT)"
	default:
		return Timeseries{}, &hosts.ValidationError{Field: "group_by", Reason: "must be one of " + strings.Join(GroupBys, ", ")}
	}
	name, table, size := q.step(f)
	from, to := alignDown(f.From.UnixMilli(), size), f.To.UnixMilli()
	n := (to - from + size - 1) / size
	if n > maxBuckets {
		return Timeseries{}, fmt.Errorf("%w: %d %s buckets, at most %d", ErrRangeTooLong, n, name, maxBuckets)
	}
	w := q.newWhere()
	query := `SELECT r.bucket, ` + key + `, SUM(r.requests), SUM(r.bytes_out),
	SUM(CASE WHEN r.status_class = 5 THEN r.requests ELSE 0 END), SUM(r.time_sum_ms), SUM(r.requests - r.long_lived)
FROM ` + table + ` r`
	if raw {
		if !q.inRaw(f.From) {
			return Timeseries{}, errRawFilters
		}
		rawScope(&w, f, "r.", from, to)
		query = `SELECT r.ts - r.ts % ` + strconv.FormatInt(size, 10) + `, ` + key + `, COUNT(*), SUM(r.bytes_out),
	SUM(CASE WHEN r.status BETWEEN 500 AND 599 THEN 1 ELSE 0 END), SUM(` + timedMS("r.") + `), SUM(` + timedOne("r.") + `)
FROM an_requests r`
	} else {
		scope(&w, f, "r.", "bucket", from, to)
		dims(&w, f, "r.", statusClass)
	}
	group := "1"
	if groupBy != "none" {
		group += ", 2"
	}

	type acc struct{ req, bytes, errs, time, timed int64 }
	buckets := map[string]map[int64]*acc{}
	totals := map[string]int64{}
	err := q.run(ctx, func(ctx context.Context) error {
		return q.each(ctx, query+join+` WHERE `+w.String()+` GROUP BY `+group, w.args, func(rs *sql.Rows) error {
			var t int64
			var k string
			var a acc
			if err := rs.Scan(&t, &k, &a.req, &a.bytes, &a.errs, &a.time, &a.timed); err != nil {
				return err
			}
			switch groupBy {
			case "host":
				k = apiHostID(k)
			case "country":
				if k == "" {
					k = "unknown"
				}
			case "status_class":
				k = statusClassKey(k)
			}
			m := buckets[k]
			if m == nil {
				m = map[int64]*acc{}
				buckets[k] = m
			}
			if b := m[t]; b != nil {
				b.req, b.bytes, b.errs, b.time, b.timed = b.req+a.req, b.bytes+a.bytes, b.errs+a.errs, b.time+a.time, b.timed+a.timed
			} else {
				m[t] = &a
			}
			totals[k] += a.req
			return nil
		})
	})
	if err != nil {
		return Timeseries{}, err
	}

	if groupBy == "none" && len(totals) == 0 {
		totals["all"] = 0
		buckets["all"] = map[int64]*acc{}
	}
	keys := make([]string, 0, len(totals))
	for k := range totals {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		return cmp.Or(cmp.Compare(totals[b], totals[a]), cmp.Compare(a, b))
	})
	if len(keys) > seriesMax {
		other := map[int64]*acc{}
		for _, k := range keys[seriesMax:] {
			for t, a := range buckets[k] {
				if b := other[t]; b != nil {
					b.req, b.bytes, b.errs, b.time, b.timed = b.req+a.req, b.bytes+a.bytes, b.errs+a.errs, b.time+a.time, b.timed+a.timed
				} else {
					c := *a
					other[t] = &c
				}
			}
		}
		keys = append(keys[:seriesMax], "other")
		buckets["other"] = other
	}
	ts := Timeseries{Step: name, Series: make([]Series, 0, len(keys))}
	for _, k := range keys {
		s := Series{Key: k, Points: make([]Point, 0, n)}
		for t := from; t < to; t += size {
			p := Point{T: t}
			if a := buckets[k][t]; a != nil {
				p.Requests, p.BytesOut, p.Errors, p.TimedRequests = a.req, a.bytes, a.errs, a.timed
				if a.timed > 0 {
					p.AvgResponseMS = float64(a.time) / float64(a.timed)
				}
			}
			s.Points = append(s.Points, p)
		}
		ts.Series = append(ts.Series, s)
	}
	return ts, nil
}

// SplitStatus are the requests of a split per status class. S403 and S404 come from raw rows only: nil when the range
// starts before the raw retention.
type SplitStatus struct {
	S2xx, S3xx, S4xx, S5xx int64
	S403, S404             *int64
}

// SplitPoint is one bucket of a split. T is the bucket start (unix ms).
type SplitPoint struct {
	T, Requests, S2xx, S3xx, S4xx, S5xx int64
}

// Split is the status split of a range: totals, status classes and one point per bucket. From and To are the range
// read (From aligned down to the step). Source is rollup (requests, classes and points from the minute, hour or day
// rollups; 403 and 404 from raw rows) or raw (every number from raw rows, for a raw-only filter).
type Split struct {
	From, To int64
	Step     string
	Requests int64
	// Visitors are counted like Totals.Visitors (nil where unknown).
	Visitors *int64
	Status   SplitStatus
	Points   []SplitPoint
	Source   string
}

// steps maps a step name to its rollup table and bucket size.
var steps = map[string]struct {
	table string
	size  int64
}{"minute": {"an_rollup_minute", minuteMS}, "hour": {"an_rollup_hour", hourMS}, "day": {"an_rollup_day", dayMS}}

// Split returns the requests, visitors and status split of f with one point per bucket (every bucket from From aligned
// down to the step up to To; buckets without requests are zero). step "" picks the step like Timeseries; minute,
// hour or day force it (the previous range of a comparison uses the step of the current one). The status classes
// come from the rollups, 403 and 404 from raw rows (nil when the range starts before the raw retention). With a
// raw-only filter every number comes from raw rows and a range starting before the raw retention returns
// ErrOutsideRawRetention. More than 5000 buckets return ErrRangeTooLong.
func (q *Query) Split(ctx context.Context, f Filter, step string) (Split, error) {
	if err := f.validate(); err != nil {
		return Split{}, err
	}
	name, table, size := q.step(f)
	if step != "" && step != name {
		st, ok := steps[step]
		if !ok {
			return Split{}, &hosts.ValidationError{Field: "step", Reason: "must be minute, hour or day"}
		}
		name, table, size = step, st.table, st.size
	}
	from, to := alignDown(f.From.UnixMilli(), size), f.To.UnixMilli()
	n := (to - from + size - 1) / size
	if n > maxBuckets {
		return Split{}, fmt.Errorf("%w: %d %s buckets, at most %d", ErrRangeTooLong, n, name, maxBuckets)
	}
	raw := f.NeedsRaw()
	if raw && !q.inRaw(f.From) {
		return Split{}, errRawFilters
	}
	withCodes := q.inRaw(time.UnixMilli(from))
	sp := Split{From: from, To: to, Step: name, Source: "rollup", Points: make([]SplitPoint, 0, n)}
	if raw {
		sp.Source = "raw"
	}
	byBucket := map[int64]*SplitPoint{}
	var s403, s404 int64
	err := q.run(ctx, func(ctx context.Context) error {
		w := q.newWhere()
		var query string
		if raw {
			rawScope(&w, f, "r.", from, to)
			class := func(lo int) string {
				return "SUM(CASE WHEN r.status BETWEEN " + strconv.Itoa(lo) + " AND " + strconv.Itoa(lo+99) + " THEN 1 ELSE 0 END)"
			}
			query = `SELECT r.ts - r.ts % ` + strconv.FormatInt(size, 10) + `, COUNT(*), ` + class(200) + `, ` + class(300) + `, ` +
				class(400) + `, ` + class(500) + `, SUM(CASE WHEN r.status = 403 THEN 1 ELSE 0 END), SUM(CASE WHEN r.status = 404 THEN 1 ELSE 0 END)
FROM an_requests r WHERE ` + w.String() + ` GROUP BY 1`
		} else {
			scope(&w, f, "r.", "bucket", from, to)
			dims(&w, f, "r.", "r.status_class")
			class := func(c int) string {
				return "SUM(CASE WHEN r.status_class = " + strconv.Itoa(c) + " THEN r.requests ELSE 0 END)"
			}
			query = `SELECT r.bucket, SUM(r.requests), ` + class(2) + `, ` + class(3) + `, ` + class(4) + `, ` + class(5) + `, 0, 0
FROM ` + table + ` r WHERE ` + w.String() + ` GROUP BY r.bucket`
		}
		err := q.each(ctx, query, w.args, func(rs *sql.Rows) error {
			var p SplitPoint
			var c403, c404 int64
			if err := rs.Scan(&p.T, &p.Requests, &p.S2xx, &p.S3xx, &p.S4xx, &p.S5xx, &c403, &c404); err != nil {
				return err
			}
			s403, s404 = s403+c403, s404+c404
			if b := byBucket[p.T]; b != nil {
				b.Requests, b.S2xx, b.S3xx, b.S4xx, b.S5xx = b.Requests+p.Requests, b.S2xx+p.S2xx, b.S3xx+p.S3xx, b.S4xx+p.S4xx, b.S5xx+p.S5xx
			} else {
				byBucket[p.T] = &p
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("split: %w", err)
		}
		if !raw && withCodes {
			w := q.newWhere()
			rawScope(&w, f, "", from, to)
			w.add("status IN (403, 404)")
			if err := q.db.R.QueryRowContext(ctx, q.db.Rebind(`SELECT COALESCE(SUM(CASE WHEN status = 403 THEN 1 ELSE 0 END), 0),
	COALESCE(SUM(CASE WHEN status = 404 THEN 1 ELSE 0 END), 0) FROM an_requests WHERE `+w.String()), w.args...).Scan(&s403, &s404); err != nil {
				return fmt.Errorf("split 403/404: %w", err)
			}
		}
		sp.Visitors, err = q.visitors(ctx, f, from, to)
		return err
	})
	if err != nil {
		return Split{}, err
	}
	for t := from; t < to; t += size {
		p := SplitPoint{T: t}
		if b := byBucket[t]; b != nil {
			p = *b
		}
		sp.Points = append(sp.Points, p)
		sp.Requests += p.Requests
		sp.Status.S2xx, sp.Status.S3xx, sp.Status.S4xx, sp.Status.S5xx = sp.Status.S2xx+p.S2xx, sp.Status.S3xx+p.S3xx,
			sp.Status.S4xx+p.S4xx, sp.Status.S5xx+p.S5xx
	}
	if raw || withCodes {
		sp.Status.S403, sp.Status.S404 = &s403, &s404
	}
	return sp, nil
}

// rawTopDims: join and key expression of every dimension on an_requests r.
var rawTopDims = map[string]struct{ join, key, extra string }{
	"domains":       {"JOIN an_domains x ON x.id = r.domain_id", "x.name", ""},
	"paths":         {"JOIN an_paths x ON x.id = r.path_id", "SUBSTR(x.path, 1, 512)", ""},
	"slowest_paths": {"JOIN an_paths x ON x.id = r.path_id", "SUBSTR(x.path, 1, 512)", ""},
	"referrers":     {"JOIN an_referrers x ON x.id = r.referrer_id", "x.domain", ""},
	"browsers":      {"JOIN an_agents x ON x.id = r.agent_id", "x.browser", ""},
	"os":            {"JOIN an_agents x ON x.id = r.agent_id", "x.os", ""},
	"devices":       {"JOIN an_agents x ON x.id = r.agent_id", "x.device", ""},
	"countries":     {"", "r.country", ""},
	"asns":          {"", "CASE WHEN r.asn = 0 THEN '' ELSE CAST(r.asn AS TEXT) END", ""},
	"status":        {"", "CAST(r.status AS TEXT)", ""},
	"ips":           {"", "r.ip", "r.ip_state < 2"},
	"bots": {"JOIN an_agents x ON x.id = r.agent_id",
		"CASE WHEN x.browser <> '' THEN x.browser WHEN x.ua <> '' THEN SUBSTR(x.ua, 1, 512) ELSE '(no user agent)' END", "r.bot = 1"},
	// only for Values (not in TopDimensions): raw rows only
	"methods":     {"", "r.method", ""},
	"user_agents": {"JOIN an_agents x ON x.id = r.agent_id", "SUBSTR(x.ua, 1, 512)", ""},
}

// ValueDimensions are the dimensions of Values.
var ValueDimensions = []string{"domains", "paths", "referrers", "browsers", "os", "devices", "countries", "asns", "status", "ips",
	"methods", "user_agents"}

const (
	valuesDefault = 20
	valuesMax     = 50
)

// dailyTopKinds maps dimensions to their an_top_day kind.
var dailyTopKinds = map[string]string{
	"paths": "path", "referrers": "referrer_domain", "browsers": "browser", "os": "os", "devices": "device", "asns": "asn",
}

// Top returns the top keys of a dimension, ordered by requests (slowest_paths:
// by average response time). Whole closed UTC days in the range come from the
// daily data and the rest from raw rows (source raw, daily or mixed): domains,
// countries and status come from the day rollups, paths, referrers (referrer
// domains), browsers, os, devices and asns from the daily top lists. Status
// keys are codes (200) from raw rows only, else classes (2xx). ips,
// slowest_paths and bots, and the daily top-list dimensions with a country,
// status class or bot filter, and every dimension with a raw-only filter, read
// raw rows for the whole range and return ErrOutsideRawRetention when it
// starts before the raw retention. Keys are cut to 512 characters.
func (q *Query) Top(ctx context.Context, f Filter, dim string, limit int) (Top, error) {
	if err := f.validate(); err != nil {
		return Top{}, err
	}
	if !slices.Contains(TopDimensions, dim) {
		return Top{}, &hosts.ValidationError{Field: "dimension", Reason: "must be one of " + strings.Join(TopDimensions, ", ")}
	}
	if limit == 0 {
		limit = topDefault
	}
	if limit < 1 || limit > topMax {
		return Top{}, &hosts.ValidationError{Field: "limit", Reason: fmt.Sprintf("must be between 1 and %d", topMax)}
	}
	return q.top(ctx, f, dim, limit, "")
}

// Values returns the keys of a dimension that contain search (case-insensitive; "" = every key), ordered by
// requests, for the value suggestions of a filter condition: the top list of the dimension (see Top) with the key
// filtered in SQL, in the raw and the daily parts. methods and user_agents read raw rows only. An answer that needs
// raw rows for a range that starts before the raw retention is Source "none" without items, never an error. limit
// is 1..50, 0 = 20.
func (q *Query) Values(ctx context.Context, f Filter, dim, search string, limit int) (Top, error) {
	if err := f.validate(); err != nil {
		return Top{}, err
	}
	if !slices.Contains(ValueDimensions, dim) {
		return Top{}, &hosts.ValidationError{Field: "dimension", Reason: "must be one of " + strings.Join(ValueDimensions, ", ")}
	}
	if limit == 0 {
		limit = valuesDefault
	}
	if limit < 1 || limit > valuesMax {
		return Top{}, &hosts.ValidationError{Field: "limit", Reason: fmt.Sprintf("must be between 1 and %d", valuesMax)}
	}
	like := ""
	if search != "" {
		like = likePattern(OpContains, search)
	}
	top, err := q.top(ctx, f, dim, limit, like)
	if errors.Is(err, ErrOutsideRawRetention) {
		return Top{Dimension: dim, Source: "none", Items: []TopItem{}}, nil
	}
	return top, err
}

// top is Top without the input checks; like ("" = none) is a LIKE pattern the keys must match, case-insensitive.
func (q *Query) top(ctx context.Context, f Filter, dim string, limit int, like string) (Top, error) {
	top := Top{Dimension: dim, Source: "raw", Items: []TopItem{}}
	err := q.run(ctx, func(ctx context.Context) error {
		daily := !f.NeedsRaw() && (dailyTopKinds[dim] != "" && f.onlyHostFilters() || dim == "domains" || dim == "countries" || dim == "status")
		if !daily {
			switch {
			case q.inRaw(f.From):
			case f.NeedsRaw():
				return errRawFilters
			case dailyTopKinds[dim] != "":
				return fmt.Errorf("%w: the daily %s list cannot filter by country, status_class or bots", ErrOutsideRawRetention, dim)
			default:
				return fmt.Errorf("%w: %s needs raw rows", ErrOutsideRawRetention, dim)
			}
		}
		var days span // empty: raw rows only
		var raw []span
		var err error
		if daily {
			if days, raw, err = q.parts(ctx, f.From.UnixMilli(), f.To.UnixMilli()); err != nil {
				return fmt.Errorf("top %s: %w", dim, err)
			}
		}
		if days.empty() {
			top.Items, err = q.rawTop(ctx, f, dim, limit, like)
		} else {
			top.Source = "daily"
			if len(raw) > 0 {
				top.Source = "mixed"
			}
			top.Items, err = q.mergedTop(ctx, f, dim, limit, like, days, raw)
		}
		if err == nil && dim == "asns" {
			err = q.asnLabels(ctx, top.Items)
		}
		return err
	})
	if err != nil {
		return Top{}, err
	}
	return top, nil
}

func (q *Query) rawTop(ctx context.Context, f Filter, dim string, limit int, like string) ([]TopItem, error) {
	return q.rawTopWhere(ctx, f, dim, limit, like, "")
}

// rawTopWhere is rawTop with the extra condition cond on an_requests r ("" = none).
func (q *Query) rawTopWhere(ctx context.Context, f Filter, dim string, limit int, like, cond string) ([]TopItem, error) {
	d := rawTopDims[dim]
	w := q.newWhere()
	rawScope(&w, f, "r.", f.From.UnixMilli(), f.To.UnixMilli())
	if d.extra != "" {
		w.add(d.extra)
	}
	if cond != "" {
		w.add(cond)
	}
	w.add(d.key + " <> ''")
	keyLike(&w, d.key, like)
	order := "2 DESC, 1"
	if dim == "slowest_paths" {
		// long-lived requests have no response time: the slowest paths are ranked by their timed requests only
		w.add("r.long_lived = 0")
		order = "CAST(SUM(r.request_ms) AS DOUBLE PRECISION) / COUNT(*) DESC, 1"
	}
	items := []TopItem{}
	err := q.each(ctx, `SELECT `+d.key+`, COUNT(*), COUNT(DISTINCT CASE WHEN r.bot = 0 THEN r.visitor END),
	COALESCE(SUM(`+timedMS("r.")+`), 0), COALESCE(SUM(`+timedOne("r.")+`), 0)
FROM an_requests r `+d.join+` WHERE `+w.String()+` GROUP BY 1 ORDER BY `+order+` LIMIT `+strconv.Itoa(limit), w.args,
		func(rs *sql.Rows) error {
			var it TopItem
			var visitors, timeSum, timed int64
			if err := rs.Scan(&it.Key, &it.Requests, &visitors, &timeSum, &timed); err != nil {
				return err
			}
			it.Label = it.Key
			if dim != "bots" {
				it.Visitors = &visitors
			}
			if timed > 0 {
				avg := float64(timeSum) / float64(timed)
				it.AvgResponseMS = &avg
			}
			items = append(items, it)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("top %s: %w", dim, err)
	}
	return items, nil
}

// keyLike adds the key filter of Values: key matches the LIKE pattern like, case-insensitive ("" = no filter).
func keyLike(w *where, key, like string) {
	if like != "" {
		w.add("LOWER("+key+") LIKE LOWER(?) ESCAPE '\\'", like)
	}
}

// mergeKeys is the number of keys each part of a merged top list contributes.
const mergeKeys = 1000

// mergedTop sums the whole closed days (days) from the daily data and the
// raw parts from raw rows. domains, countries and status (classes) read
// an_rollup_day, which applies every filter; their average response time is
// known, their visitors only for domains without country, status or bot
// filter (an_visitors_day). The other dimensions read an_top_day, which keeps
// the 100 largest keys per day, host and domain: their sums are approximate
// and have no average response time. Each part contributes at most mergeKeys
// keys.
func (q *Query) mergedTop(ctx context.Context, f Filter, dim string, limit int, like string, days span, raw []span) ([]TopItem, error) {
	type acc struct{ req, vis, time, timed int64 }
	sums := map[string]*acc{}
	add := func(key string, req, vis, time, timed int64) {
		a := sums[key]
		if a == nil {
			a = &acc{}
			sums[key] = a
		}
		a.req, a.vis, a.time, a.timed = a.req+req, a.vis+vis, a.time+time, a.timed+timed
	}
	rollup := dailyTopKinds[dim] == ""
	withVisitors := !rollup || dim == "domains" && f.onlyHostFilters()

	w := q.newWhere()
	if rollup {
		key, join := "r.country", ""
		switch dim {
		case "domains":
			key, join = "x.name", "JOIN an_domains x ON x.id = r.domain_id"
		case "status":
			key = "CAST(r.status_class AS TEXT)"
		}
		scope(&w, f, "r.", "bucket", days.from, days.to)
		dims(&w, f, "r.", "r.status_class")
		w.add(key + " <> ''")
		keyLike(&w, key, like)
		err := q.each(ctx, `SELECT `+key+`, SUM(r.requests), SUM(r.time_sum_ms), SUM(r.requests - r.long_lived) FROM an_rollup_day r `+join+`
WHERE `+w.String()+` GROUP BY 1`, w.args, func(rs *sql.Rows) error {
			var k string
			var req, timeSum, timed int64
			if err := rs.Scan(&k, &req, &timeSum, &timed); err != nil {
				return err
			}
			add(k, req, 0, timeSum, timed)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("top %s: %w", dim, err)
		}
		if withVisitors {
			w = q.newWhere()
			scope(&w, f, "v.", "day", days.from, days.to)
			err = q.each(ctx, `SELECT x.name, SUM(v.visitors) FROM an_visitors_day v JOIN an_domains x ON x.id = v.domain_id
WHERE `+w.String()+` GROUP BY x.name`, w.args, func(rs *sql.Rows) error {
				var name string
				var n int64
				if err := rs.Scan(&name, &n); err != nil {
					return err
				}
				if a := sums[name]; a != nil {
					a.vis += n
				}
				return nil
			})
			if err != nil {
				return nil, fmt.Errorf("top domains visitors: %w", err)
			}
		}
	} else {
		scope(&w, f, "", "day", days.from, days.to)
		w.add("kind = ?", dailyTopKinds[dim])
		keyLike(&w, "key", like)
		err := q.each(ctx, `SELECT key, SUM(requests), SUM(visitors) FROM an_top_day WHERE `+w.String()+`
GROUP BY key ORDER BY 2 DESC, 1 LIMIT `+strconv.Itoa(mergeKeys), w.args, func(rs *sql.Rows) error {
			var k string
			var req, vis int64
			if err := rs.Scan(&k, &req, &vis); err != nil {
				return err
			}
			add(k, req, vis, 0, 0)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("top %s: %w", dim, err)
		}
	}

	d := rawTopDims[dim]
	key := d.key
	if dim == "status" {
		key = "CAST(" + rawStatusClass("r.") + " AS TEXT)"
	}
	for _, p := range raw {
		w := q.newWhere()
		rawScope(&w, f, "r.", p.from, p.to)
		w.add(key + " <> ''")
		keyLike(&w, key, like)
		err := q.each(ctx, `SELECT `+key+`, COUNT(*), COUNT(DISTINCT CASE WHEN r.bot = 0 THEN r.visitor END),
	COALESCE(SUM(`+timedMS("r.")+`), 0), COALESCE(SUM(`+timedOne("r.")+`), 0)
FROM an_requests r `+d.join+` WHERE `+w.String()+` GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT `+strconv.Itoa(mergeKeys), w.args,
			func(rs *sql.Rows) error {
				var k string
				var req, vis, timeSum, timed int64
				if err := rs.Scan(&k, &req, &vis, &timeSum, &timed); err != nil {
					return err
				}
				add(k, req, vis, timeSum, timed)
				return nil
			})
		if err != nil {
			return nil, fmt.Errorf("top %s: %w", dim, err)
		}
	}

	items := make([]TopItem, 0, len(sums))
	for k, a := range sums {
		if a.req == 0 {
			continue
		}
		it := TopItem{Key: k, Requests: a.req}
		if dim == "status" {
			it.Key = statusClassKey(k)
		}
		it.Label = it.Key
		if withVisitors {
			vis := a.vis
			it.Visitors = &vis
		}
		if rollup && a.timed > 0 {
			avg := float64(a.time) / float64(a.timed)
			it.AvgResponseMS = &avg
		}
		items = append(items, it)
	}
	slices.SortFunc(items, func(a, b TopItem) int {
		return cmp.Or(cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Key, b.Key))
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items, nil
}

// asnLabels sets the organization name of every ASN item as its label.
func (q *Query) asnLabels(ctx context.Context, items []TopItem) error {
	if len(items) == 0 {
		return nil
	}
	args := make([]any, 0, len(items))
	for _, it := range items {
		if n, err := strconv.ParseInt(it.Key, 10, 64); err == nil {
			args = append(args, n)
		}
	}
	if len(args) == 0 {
		return nil
	}
	orgs := map[string]string{}
	err := q.each(ctx, "SELECT asn, org FROM an_asns WHERE asn IN ("+strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")+")", args,
		func(rs *sql.Rows) error {
			var asn int64
			var org string
			if err := rs.Scan(&asn, &org); err != nil {
				return err
			}
			orgs[strconv.FormatInt(asn, 10)] = org
			return nil
		})
	if err != nil {
		return fmt.Errorf("asn names: %w", err)
	}
	for i := range items {
		if org := orgs[items[i].Key]; org != "" {
			items[i].Label = org
		}
	}
	return nil
}

var ipStates = [...]string{"full", "truncated", "none"}

// Requests returns raw rows newest first, ordered by (ts, id) descending.
// cursor is the NextCursor of the previous page ("<ts>.<id>"); NextCursor is
// "" on the last page.
func (q *Query) Requests(ctx context.Context, f Filter, cursor string, limit int) (Page, error) {
	if err := f.validate(); err != nil {
		return Page{}, err
	}
	if limit == 0 {
		limit = requestsDefault
	}
	if limit < 1 || limit > requestsMax {
		return Page{}, &hosts.ValidationError{Field: "limit", Reason: fmt.Sprintf("must be between 1 and %d", requestsMax)}
	}
	w := q.newWhere()
	rawScope(&w, f, "r.", f.From.UnixMilli(), f.To.UnixMilli())
	if cursor != "" {
		tsText, idText, ok := strings.Cut(cursor, ".")
		ts, err1 := strconv.ParseInt(tsText, 10, 64)
		id, err2 := strconv.ParseInt(idText, 10, 64)
		if !ok || err1 != nil || err2 != nil {
			return Page{}, &hosts.ValidationError{Field: "cursor", Reason: "must be the next_cursor of the previous page"}
		}
		// r.ts <= ? lets Postgres use the ts index for the OR.
		w.add("r.ts <= ? AND (r.ts < ? OR (r.ts = ? AND r.id < ?))", ts, ts, ts, id)
	}
	page := Page{Items: []RequestRow{}}
	err := q.run(ctx, func(ctx context.Context) error {
		return q.each(ctx, `SELECT r.id, r.ts, r.host_id, COALESCE(d.name, ''), r.method, COALESCE(p.path, ''), r.query,
	r.status, r.proto, r.bytes_out, r.bytes_in, r.request_ms, r.upstream_ms, r.upstream_addr, r.upstream_status, r.upstream_error,
	CASE WHEN r.ip_state < 2 THEN r.ip ELSE '' END, r.ip_state, r.ip_anon_at, r.country, r.region, r.city, r.asn, COALESCE(s.org, ''),
	COALESCE(a.ua, ''), COALESCE(a.browser, ''), COALESCE(a.os, ''), COALESCE(a.device, ''), r.bot,
	COALESCE(x.url, ''), COALESCE(x.domain, ''), r.tls, r.cache, r.request_id, r.cf_ray, r.long_lived, r.traffic, r.blocked, r.rule
FROM an_requests r
LEFT JOIN an_domains d ON d.id = r.domain_id
LEFT JOIN an_paths p ON p.id = r.path_id
LEFT JOIN an_agents a ON a.id = r.agent_id
LEFT JOIN an_referrers x ON x.id = r.referrer_id
LEFT JOIN an_asns s ON s.asn = r.asn
WHERE `+w.String()+` ORDER BY r.ts DESC, r.id DESC LIMIT `+strconv.Itoa(limit+1), w.args, func(rs *sql.Rows) error {
			var r RequestRow
			var upErr, ipState, bot, longLived, traffic, blocked, rule int
			if err := rs.Scan(&r.ID, &r.TS, &r.HostID, &r.Domain, &r.Method, &r.Path, &r.Query,
				&r.Status, &r.Proto, &r.BytesOut, &r.BytesIn, &r.RequestMS, &r.UpstreamMS, &r.UpstreamAddr, &r.UpstreamStatus, &upErr,
				&r.IP, &ipState, &r.IPAnonAt, &r.Country, &r.Region, &r.City, &r.ASN, &r.ASNOrg,
				&r.UserAgent, &r.Browser, &r.OS, &r.Device, &bot,
				&r.Referrer, &r.ReferrerDomain, &r.TLS, &r.Cache, &r.RequestID, &r.CFRay, &longLived, &traffic, &blocked, &rule); err != nil {
				return err
			}
			r.Traffic, r.Blocked, r.Rule = TrafficName(traffic), BlockName(blocked), RuleName(rule)
			r.HostID = apiHostID(r.HostID)
			r.UpstreamError, r.Bot, r.LongLived = upErr != 0, bot != 0, longLived != 0
			if ipState >= 0 && ipState < len(ipStates) {
				r.IPState = ipStates[ipState]
			}
			page.Items = append(page.Items, r)
			return nil
		})
	})
	if err != nil {
		return Page{}, fmt.Errorf("requests: %w", err)
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1]
		page.NextCursor = strconv.FormatInt(last.TS, 10) + "." + strconv.FormatInt(last.ID, 10)
	}
	return page, nil
}

// ThreatPoint is one bucket of ThreatCounts: the requests, the refused requests by block class name and the rule hits
// by rule name (only classes and rules with requests).
type ThreatPoint struct {
	T, Requests int64
	Blocked     map[string]int64
	Rules       map[string]int64
}

// ThreatCount is one entry of a threat top list: Key is a host ID ("_" = default server) or a country code ("" =
// unknown); Rejected are its refused requests, RuleHits its requests with a rule hit.
type ThreatCount struct {
	Key                          string
	Requests, Rejected, RuleHits int64
}

// ThreatCounts are the request counts of a range grouped by block class and rule: every bucket from From aligned down
// to the step up to To, the totals and the top 10 hosts and countries by refused requests plus rule hits. Source is
// rollup (the hour or day rollups, also beyond the raw retention) or raw (a raw-only filter).
type ThreatCounts struct {
	From, To           int64
	Step, Source       string
	Requests, Rejected int64
	Blocked, Rules     map[string]int64
	Points             []ThreatPoint
	Hosts, Countries   []ThreatCount
}

// threatTop is the length of the ThreatCounts top lists.
const threatTop = 10

// ThreatCounts counts the requests of f by block class and rule per step bucket (step hour or day) from the rollups;
// with a raw-only filter from raw rows (a range starting before the raw retention then returns
// ErrOutsideRawRetention). More than 5000 buckets return ErrRangeTooLong.
func (q *Query) ThreatCounts(ctx context.Context, f Filter, step string) (ThreatCounts, error) {
	if err := f.validate(); err != nil {
		return ThreatCounts{}, err
	}
	st, ok := steps[step]
	if !ok || step == "minute" {
		return ThreatCounts{}, &hosts.ValidationError{Field: "step", Reason: "must be hour or day"}
	}
	from, to := alignDown(f.From.UnixMilli(), st.size), f.To.UnixMilli()
	n := (to - from + st.size - 1) / st.size
	if n > maxBuckets {
		return ThreatCounts{}, fmt.Errorf("%w: %d %s buckets, at most %d", ErrRangeTooLong, n, step, maxBuckets)
	}
	raw := f.NeedsRaw()
	if raw && !q.inRaw(f.From) {
		return ThreatCounts{}, errRawFilters
	}
	out := ThreatCounts{From: from, To: to, Step: step, Source: "rollup", Blocked: map[string]int64{}, Rules: map[string]int64{},
		Points: make([]ThreatPoint, 0, n), Hosts: []ThreatCount{}, Countries: []ThreatCount{}}
	// bucket, count and table of the two sources
	bucket, count, table := "r.bucket", "r.requests", st.table+" r"
	w := q.newWhere()
	if raw {
		out.Source = "raw"
		bucket, count, table = "r.ts - r.ts % "+strconv.FormatInt(st.size, 10), "1", "an_requests r"
		rawScope(&w, f, "r.", from, to)
	} else {
		scope(&w, f, "r.", "bucket", from, to)
		dims(&w, f, "r.", "r.status_class")
	}
	byBucket := map[int64]*ThreatPoint{}
	err := q.run(ctx, func(ctx context.Context) error {
		err := q.each(ctx, `SELECT `+bucket+`, r.blocked, r.rule, SUM(`+count+`) FROM `+table+` WHERE `+w.String()+` GROUP BY 1, 2, 3`, w.args,
			func(rs *sql.Rows) error {
				var t, c int64
				var blocked, rule int
				if err := rs.Scan(&t, &blocked, &rule, &c); err != nil {
					return err
				}
				p := byBucket[t]
				if p == nil {
					p = &ThreatPoint{T: t, Blocked: map[string]int64{}, Rules: map[string]int64{}}
					byBucket[t] = p
				}
				p.Requests += c
				out.Requests += c
				if b := BlockName(blocked); b != "" {
					p.Blocked[b] += c
					out.Blocked[b] += c
					out.Rejected += c
				}
				if r := RuleName(rule); r != "" {
					p.Rules[r] += c
					out.Rules[r] += c
				}
				return nil
			})
		if err != nil {
			return fmt.Errorf("threat counts: %w", err)
		}
		top := func(key string, dst *[]ThreatCount) error {
			rej := `SUM(CASE WHEN r.blocked > 0 THEN ` + count + ` ELSE 0 END)`
			hits := `SUM(CASE WHEN r.rule > 0 THEN ` + count + ` ELSE 0 END)`
			return q.each(ctx, `SELECT `+key+`, SUM(`+count+`), `+rej+`, `+hits+` FROM `+table+` WHERE `+w.String()+
				` AND (r.blocked > 0 OR r.rule > 0) GROUP BY 1 ORDER BY `+rej+` + `+hits+` DESC, 1 LIMIT `+strconv.Itoa(threatTop), w.args,
				func(rs *sql.Rows) error {
					var c ThreatCount
					if err := rs.Scan(&c.Key, &c.Requests, &c.Rejected, &c.RuleHits); err != nil {
						return err
					}
					*dst = append(*dst, c)
					return nil
				})
		}
		if err := top("r.host_id", &out.Hosts); err != nil {
			return fmt.Errorf("threat hosts: %w", err)
		}
		if err := top("r.country", &out.Countries); err != nil {
			return fmt.Errorf("threat countries: %w", err)
		}
		return nil
	})
	if err != nil {
		return ThreatCounts{}, err
	}
	for i := range out.Hosts {
		out.Hosts[i].Key = apiHostID(out.Hosts[i].Key)
	}
	for t := from; t < to; t += st.size {
		p := ThreatPoint{T: t, Blocked: map[string]int64{}, Rules: map[string]int64{}}
		if b := byBucket[t]; b != nil {
			p = *b
		}
		out.Points = append(out.Points, p)
	}
	return out, nil
}

// RawStart is the first moment inside the raw retention.
func (q *Query) RawStart() time.Time { return time.UnixMilli(q.rawStart()).UTC() }
