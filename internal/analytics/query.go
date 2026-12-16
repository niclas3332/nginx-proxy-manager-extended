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
}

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
	return nil
}

// onlyHostFilters reports whether f has no country, status class or bot
// filter: the daily visitors and top lists can only filter by host and domain.
func (f Filter) onlyHostFilters() bool {
	return f.Country == "" && f.StatusClass == 0 && (f.Bots == "" || f.Bots == "include")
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
	// Visitors: distinct visitor hashes of non-bot rows (inside raw
	// retention), else the sum of the closed days' visitors; nil when that
	// sum cannot apply the country, status class or bot filter.
	Visitors      *int64
	ErrorRate     float64 // 5xx / requests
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
	AvgResponseMS                 float64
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

// Top: Source is raw (inside raw retention) or daily.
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
}

type Page struct {
	Items      []RequestRow
	NextCursor string
}

// TopDimensions are the dimensions of Top.
var TopDimensions = []string{"domains", "paths", "referrers", "browsers", "os", "devices", "countries", "asns", "status", "ips", "slowest_paths", "bots"}

// GroupBys are the group_by values of Timeseries.
var GroupBys = []string{"none", "host", "country", "status_class"}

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

// inRaw reports whether from is inside the raw retention.
func (q *Query) inRaw(from time.Time) bool {
	return from.UnixMilli() >= q.now().UnixMilli()-int64(q.settings().RawRetentionDays)*dayMS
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
}

func (w *where) add(cond string, args ...any) {
	w.parts = append(w.parts, cond)
	w.args = append(w.args, args...)
}

func (w *where) String() string { return strings.Join(w.parts, " AND ") }

// scope adds the range [from, to) on timeCol and the host and domain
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
}

func rawStatusClass(p string) string {
	return "CASE WHEN " + p + "status BETWEEN 100 AND 599 THEN " + p + "status / 100 ELSE 0 END"
}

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
// ends exactly where the current one starts.
func (q *Query) Summary(ctx context.Context, f Filter, compare bool) (Summary, error) {
	if err := f.validate(); err != nil {
		return Summary{}, err
	}
	_, table, size := q.step(f)
	from, to := alignDown(f.From.UnixMilli(), size), f.To.UnixMilli()
	var s Summary
	err := q.run(ctx, func(ctx context.Context) error {
		var err error
		if s.Totals, err = q.totals(ctx, f, table, from, to); err != nil {
			return err
		}
		if compare {
			prev, err := q.totals(ctx, f, table, from-(to-from), from)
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
	var w where
	scope(&w, f, "", "bucket", from, to)
	dims(&w, f, "", "status_class")
	var t Totals
	var timeSum, errs int64
	err := q.db.R.QueryRowContext(ctx, q.db.Rebind(`SELECT COALESCE(SUM(requests), 0), COALESCE(SUM(bytes_out), 0),
	COALESCE(SUM(bytes_in), 0), COALESCE(SUM(time_sum_ms), 0), COALESCE(SUM(CASE WHEN status_class = 5 THEN requests ELSE 0 END), 0)
FROM `+table+` WHERE `+w.String()), w.args...).Scan(&t.Requests, &t.BytesOut, &t.BytesIn, &timeSum, &errs)
	if err != nil {
		return Totals{}, fmt.Errorf("totals: %w", err)
	}
	if t.Requests > 0 {
		t.ErrorRate = float64(errs) / float64(t.Requests)
		t.AvgResponseMS = float64(timeSum) / float64(t.Requests)
	}
	if t.Visitors, err = q.visitors(ctx, f, from, to); err != nil {
		return Totals{}, err
	}
	return t, nil
}

// visitors counts distinct non-bot visitors in the raw rows of [from, to)
// when from is inside the raw retention, else sums an_visitors_day (nil with
// country, status or bot filters).
func (q *Query) visitors(ctx context.Context, f Filter, from, to int64) (*int64, error) {
	var n int64
	var w where
	if q.inRaw(time.UnixMilli(from)) {
		scope(&w, f, "", "ts", from, to)
		dims(&w, f, "", rawStatusClass(""))
		w.add("bot = 0")
		if err := q.db.R.QueryRowContext(ctx, q.db.Rebind("SELECT COUNT(DISTINCT visitor) FROM an_requests WHERE "+w.String()),
			w.args...).Scan(&n); err != nil {
			return nil, fmt.Errorf("visitors: %w", err)
		}
		return &n, nil
	}
	if !f.onlyHostFilters() {
		return nil, nil
	}
	scope(&w, f, "", "day", alignDown(from, dayMS), to)
	if err := q.db.R.QueryRowContext(ctx, q.db.Rebind("SELECT COALESCE(SUM(visitors), 0) FROM an_visitors_day WHERE "+w.String()),
		w.args...).Scan(&n); err != nil {
		return nil, fmt.Errorf("visitors: %w", err)
	}
	return &n, nil
}

// Timeseries returns every bucket from From aligned down to the step up to To
// (buckets without requests are zero), grouped by none | host | country |
// status_class. The 10 keys with the most requests get their own series, the
// rest is merged into "other". group_by none always has the series "all"; the
// other groupings have one series per key with requests. More than 5000
// buckets return ErrRangeTooLong.
func (q *Query) Timeseries(ctx context.Context, f Filter, groupBy string) (Timeseries, error) {
	if err := f.validate(); err != nil {
		return Timeseries{}, err
	}
	if groupBy == "" {
		groupBy = "none"
	}
	var key string
	switch groupBy {
	case "none":
		key = "'all'"
	case "host":
		key = "host_id"
	case "country":
		key = "country"
	case "status_class":
		key = "CAST(status_class AS TEXT)"
	default:
		return Timeseries{}, &hosts.ValidationError{Field: "group_by", Reason: "must be one of " + strings.Join(GroupBys, ", ")}
	}
	name, table, size := q.step(f)
	from, to := alignDown(f.From.UnixMilli(), size), f.To.UnixMilli()
	n := (to - from + size - 1) / size
	if n > maxBuckets {
		return Timeseries{}, fmt.Errorf("%w: %d %s buckets, at most %d", ErrRangeTooLong, n, name, maxBuckets)
	}
	var w where
	scope(&w, f, "", "bucket", from, to)
	dims(&w, f, "", "status_class")
	group := "bucket"
	if groupBy != "none" {
		group += ", " + key
	}

	type acc struct{ req, bytes, errs, time int64 }
	buckets := map[string]map[int64]*acc{}
	totals := map[string]int64{}
	err := q.run(ctx, func(ctx context.Context) error {
		return q.each(ctx, `SELECT bucket, `+key+`, SUM(requests), SUM(bytes_out),
	SUM(CASE WHEN status_class = 5 THEN requests ELSE 0 END), SUM(time_sum_ms)
FROM `+table+` WHERE `+w.String()+` GROUP BY `+group, w.args, func(rs *sql.Rows) error {
			var t int64
			var k string
			var a acc
			if err := rs.Scan(&t, &k, &a.req, &a.bytes, &a.errs, &a.time); err != nil {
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
				b.req, b.bytes, b.errs, b.time = b.req+a.req, b.bytes+a.bytes, b.errs+a.errs, b.time+a.time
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
					b.req, b.bytes, b.errs, b.time = b.req+a.req, b.bytes+a.bytes, b.errs+a.errs, b.time+a.time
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
				p.Requests, p.BytesOut, p.Errors = a.req, a.bytes, a.errs
				if a.req > 0 {
					p.AvgResponseMS = float64(a.time) / float64(a.req)
				}
			}
			s.Points = append(s.Points, p)
		}
		ts.Series = append(ts.Series, s)
	}
	return ts, nil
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
}

// dailyTopKinds maps dimensions to their an_top_day kind.
var dailyTopKinds = map[string]string{
	"paths": "path", "referrers": "referrer_domain", "browsers": "browser", "os": "os", "devices": "device", "asns": "asn",
}

// Top returns the top keys of a dimension, ordered by requests (slowest_paths:
// by average response time). Inside the raw retention it reads raw rows
// (source raw); otherwise domains, countries and status (as classes 2xx)
// come from the day rollups and paths, referrers (referrer domains),
// browsers, os, devices and asns from the daily top lists (source daily);
// ips, slowest_paths and bots return ErrOutsideRawRetention. Keys are cut
// to 512 characters.
func (q *Query) Top(ctx context.Context, f Filter, dim string, limit int) (Top, error) {
	if err := f.validate(); err != nil {
		return Top{}, err
	}
	if _, ok := rawTopDims[dim]; !ok {
		return Top{}, &hosts.ValidationError{Field: "dimension", Reason: "must be one of " + strings.Join(TopDimensions, ", ")}
	}
	if limit == 0 {
		limit = topDefault
	}
	if limit < 1 || limit > topMax {
		return Top{}, &hosts.ValidationError{Field: "limit", Reason: fmt.Sprintf("must be between 1 and %d", topMax)}
	}
	top := Top{Dimension: dim, Source: "raw", Items: []TopItem{}}
	err := q.run(ctx, func(ctx context.Context) error {
		var err error
		switch {
		case q.inRaw(f.From):
			top.Items, err = q.rawTop(ctx, f, dim, limit)
		case dim == "domains" || dim == "countries" || dim == "status":
			top.Source = "daily"
			top.Items, err = q.rollupTop(ctx, f, dim, limit)
		case dailyTopKinds[dim] != "":
			if !f.onlyHostFilters() {
				return fmt.Errorf("%w: the daily %s list cannot filter by country, status_class or bots", ErrOutsideRawRetention, dim)
			}
			top.Source = "daily"
			top.Items, err = q.dailyTop(ctx, f, dim, limit)
		default:
			return fmt.Errorf("%w: %s needs raw rows", ErrOutsideRawRetention, dim)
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

func (q *Query) rawTop(ctx context.Context, f Filter, dim string, limit int) ([]TopItem, error) {
	d := rawTopDims[dim]
	var w where
	scope(&w, f, "r.", "ts", f.From.UnixMilli(), f.To.UnixMilli())
	dims(&w, f, "r.", rawStatusClass("r."))
	if d.extra != "" {
		w.add(d.extra)
	}
	w.add(d.key + " <> ''")
	order := "2 DESC, 1"
	if dim == "slowest_paths" {
		order = "CAST(SUM(r.request_ms) AS DOUBLE PRECISION) / COUNT(*) DESC, 1"
	}
	items := []TopItem{}
	err := q.each(ctx, `SELECT `+d.key+`, COUNT(*), COUNT(DISTINCT CASE WHEN r.bot = 0 THEN r.visitor END), COALESCE(SUM(r.request_ms), 0)
FROM an_requests r `+d.join+` WHERE `+w.String()+` GROUP BY 1 ORDER BY `+order+` LIMIT `+strconv.Itoa(limit), w.args,
		func(rs *sql.Rows) error {
			var it TopItem
			var visitors, timeSum int64
			if err := rs.Scan(&it.Key, &it.Requests, &visitors, &timeSum); err != nil {
				return err
			}
			it.Label = it.Key
			if dim != "bots" {
				it.Visitors = &visitors
			}
			avg := float64(timeSum) / float64(it.Requests)
			it.AvgResponseMS = &avg
			items = append(items, it)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("top %s: %w", dim, err)
	}
	return items, nil
}

// rollupTop reads domains, countries or status classes from an_rollup_day.
func (q *Query) rollupTop(ctx context.Context, f Filter, dim string, limit int) ([]TopItem, error) {
	key, join := "r.country", ""
	switch dim {
	case "domains":
		key, join = "x.name", "JOIN an_domains x ON x.id = r.domain_id"
	case "status":
		key = "CAST(r.status_class AS TEXT)"
	}
	var w where
	scope(&w, f, "r.", "bucket", alignDown(f.From.UnixMilli(), dayMS), f.To.UnixMilli())
	dims(&w, f, "r.", "r.status_class")
	w.add(key + " <> ''")
	items := []TopItem{}
	err := q.each(ctx, `SELECT `+key+`, SUM(r.requests), SUM(r.time_sum_ms) FROM an_rollup_day r `+join+`
WHERE `+w.String()+` GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT `+strconv.Itoa(limit), w.args, func(rs *sql.Rows) error {
		var it TopItem
		var timeSum int64
		if err := rs.Scan(&it.Key, &it.Requests, &timeSum); err != nil {
			return err
		}
		if dim == "status" {
			it.Key = statusClassKey(it.Key)
		}
		it.Label = it.Key
		if it.Requests > 0 {
			avg := float64(timeSum) / float64(it.Requests)
			it.AvgResponseMS = &avg
		}
		items = append(items, it)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("top %s: %w", dim, err)
	}
	if dim != "domains" || len(items) == 0 || !f.onlyHostFilters() {
		return items, nil
	}
	// Visitors of the domains: sum of the closed days.
	w = where{}
	scope(&w, f, "v.", "day", alignDown(f.From.UnixMilli(), dayMS), f.To.UnixMilli())
	visitors := map[string]int64{}
	err = q.each(ctx, `SELECT x.name, SUM(v.visitors) FROM an_visitors_day v JOIN an_domains x ON x.id = v.domain_id
WHERE `+w.String()+` GROUP BY x.name`, w.args, func(rs *sql.Rows) error {
		var name string
		var n int64
		if err := rs.Scan(&name, &n); err != nil {
			return err
		}
		visitors[name] = n
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("top domains visitors: %w", err)
	}
	for i := range items {
		n := visitors[items[i].Key]
		items[i].Visitors = &n
	}
	return items, nil
}

// dailyTop sums the daily top lists (an_top_day). Each day keeps the top 100
// keys per host and domain, so rare keys are missing.
func (q *Query) dailyTop(ctx context.Context, f Filter, dim string, limit int) ([]TopItem, error) {
	var w where
	scope(&w, f, "", "day", alignDown(f.From.UnixMilli(), dayMS), f.To.UnixMilli())
	w.add("kind = ?", dailyTopKinds[dim])
	items := []TopItem{}
	err := q.each(ctx, `SELECT key, SUM(requests), SUM(visitors) FROM an_top_day WHERE `+w.String()+`
GROUP BY key ORDER BY 2 DESC, 1 LIMIT `+strconv.Itoa(limit), w.args, func(rs *sql.Rows) error {
		var it TopItem
		var visitors int64
		if err := rs.Scan(&it.Key, &it.Requests, &visitors); err != nil {
			return err
		}
		it.Label = it.Key
		it.Visitors = &visitors
		items = append(items, it)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("top %s: %w", dim, err)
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
	var w where
	scope(&w, f, "r.", "ts", f.From.UnixMilli(), f.To.UnixMilli())
	dims(&w, f, "r.", rawStatusClass("r."))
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
	COALESCE(x.url, ''), COALESCE(x.domain, ''), r.tls, r.cache, r.request_id, r.cf_ray
FROM an_requests r
LEFT JOIN an_domains d ON d.id = r.domain_id
LEFT JOIN an_paths p ON p.id = r.path_id
LEFT JOIN an_agents a ON a.id = r.agent_id
LEFT JOIN an_referrers x ON x.id = r.referrer_id
LEFT JOIN an_asns s ON s.asn = r.asn
WHERE `+w.String()+` ORDER BY r.ts DESC, r.id DESC LIMIT `+strconv.Itoa(limit+1), w.args, func(rs *sql.Rows) error {
			var r RequestRow
			var upErr, ipState, bot int
			if err := rs.Scan(&r.ID, &r.TS, &r.HostID, &r.Domain, &r.Method, &r.Path, &r.Query,
				&r.Status, &r.Proto, &r.BytesOut, &r.BytesIn, &r.RequestMS, &r.UpstreamMS, &r.UpstreamAddr, &r.UpstreamStatus, &upErr,
				&r.IP, &ipState, &r.IPAnonAt, &r.Country, &r.Region, &r.City, &r.ASN, &r.ASNOrg,
				&r.UserAgent, &r.Browser, &r.OS, &r.Device, &bot,
				&r.Referrer, &r.ReferrerDomain, &r.TLS, &r.Cache, &r.RequestID, &r.CFRay); err != nil {
				return err
			}
			r.HostID = apiHostID(r.HostID)
			r.UpstreamError, r.Bot = upErr != 0, bot != 0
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
