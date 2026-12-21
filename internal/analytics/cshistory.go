package analytics

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// CrowdSec decision history (analytics migration 7, F6 goal 6). The crowdsec service hands every applied stream answer
// to CSHistory.Record; one goroutine (Run) merges the decisions into episodes and stores them through the writer.
// An episode is one row per (lapi_key, scope, value, type, origin class, scenario): a new decision whose key has an
// open row, or a row that ended at most an hour ago, continues that row, so a community list refresh that deletes and
// re-adds thousands of decisions with new IDs adds no rows. The counters (requests refused by CrowdSec markers,
// AppSec blocks, captcha outcomes) are counted in memory and added to an_cs_counts every minute.

// Kinds of an_cs_counts.
const (
	CSRefused       = "refused"
	CSAppSecBlock   = "appsec_block"
	CSCaptchaSolved = "captcha_solved"
	CSCaptchaFailed = "captcha_failed"
)

// End reasons of an episode.
const (
	CSEndDeleted = "deleted" // the LAPI deleted the decision (also its normal expiry)
	CSEndRemoved = "removed" // npme deleted it at the LAPI (Remove, Unblock)
	CSEndGone    = "gone"    // a full answer no longer listed it
	CSEndStopped = "stopped" // CrowdSec was turned off or another Local API is used now
	CSEndExpired = "expired" // its end time passed while it was open
)

const (
	csQueueSize     = 64
	csFlushInterval = time.Minute
	csPruneInterval = 24 * time.Hour
	csKeep          = 30 * 24 * time.Hour
	csMaxRows       = 1_000_000
	csMergeWindow   = time.Hour
	csChunk         = 5000
	csRowsPerInsert = 100 // 19 columns: 1900 parameters per statement
	csMaxCountKeys  = 10000
	csStopTimeout   = 5 * time.Second
	csTop           = 10
	csListDefault   = 100
	csListMax       = 500
	csMaxText       = 512
	csMaxValue      = 128
	csLogEvery      = time.Minute
)

// CSDecision is one decision of a stream answer after npme applied it.
type CSDecision struct {
	ID                                   int64
	Origin, Scenario, Scope, Type, Value string
	Until                                time.Time
	Applied                              bool
	SkipReason                           string
}

// CSEnded is a decision that ended: Reason is CSEndDeleted (the stream deleted it) or CSEndRemoved (npme deleted it).
type CSEnded struct {
	ID     int64
	Reason string
}

// CSDelta is one change of the decision list of a LAPI. Full: New is the complete list (rows of the LAPI missing from
// it end as gone). Off: CrowdSec was turned off, every open row ends as stopped (LAPIKey is not needed).
type CSDelta struct {
	LAPIKey, LAPI string
	At            time.Time
	Full, Off     bool
	New           []CSDecision
	Ended         []CSEnded
}

// CSLAPIKey returns the history key of a LAPI and its normalized URL: the first 16 hex characters of SHA-256 over the
// URL (scheme and host lowercased, no trailing /) + "\n" + the sorted origin filter joined by ",". The same decisions
// arrive only with the same filter, so another filter starts other episodes.
func CSLAPIKey(lapiURL string, origins []string) (key, normalized string) {
	normalized = strings.TrimRight(strings.TrimSpace(lapiURL), "/")
	if u, err := url.Parse(normalized); err == nil && u.Host != "" {
		u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Host)
		normalized = strings.TrimRight(u.String(), "/")
	}
	o := slices.Clone(origins)
	slices.Sort(o)
	sum := sha256.Sum256([]byte(normalized + "\n" + strings.Join(o, ",")))
	return hex.EncodeToString(sum[:])[:16], normalized
}

// CSOriginClass groups a decision for the charts: scenario prefix npme/ → npme; origin CAPI → capi; lists →
// lists:<scenario>; cscli, console and crowdsec stay; anything else is other.
func CSOriginClass(origin, scenario string) string {
	switch o := strings.ToLower(origin); {
	case strings.HasPrefix(strings.ToLower(scenario), "npme/"):
		return "npme"
	case o == "capi":
		return "capi"
	case o == "lists":
		return clean("lists:"+scenario, maxField)
	case o == "cscli" || o == "console" || o == "crowdsec":
		return o
	}
	return "other"
}

type csKey struct{ scope, value, typ, class, scenario string }

// csRow is an episode in memory: open, or ended within the merge window.
type csRow struct {
	id         int64
	k          csKey
	ids        []int64 // decision IDs that keep it open
	decisionID int64
	lastSeen   int64
	untilMS    int64
	endedAt    int64 // 0 = open in the database
	endReason  string
	applied    bool
	skip       string
	isNew      bool
	dirty      bool

	origin, lapi, country string
	asn                   int64
	firstSeen             int64
}

// end returns when the row ended (0 = open at ms).
func (r *csRow) end(ms int64) int64 {
	switch {
	case r.endedAt > 0:
		return r.endedAt
	case r.untilMS <= ms:
		return r.untilMS
	}
	return 0
}

type csCountKey struct {
	hour       int64
	host, kind string
}

// CSHistory stores the CrowdSec decision history and counters. Record, Count and Observe never block; Run does the
// work. The queries read the reader pool.
type CSHistory struct {
	db  *DB
	w   *Writer
	geo *GeoIP
	now func() time.Time
	log *slog.Logger

	queue   chan CSDelta
	lost    atomic.Bool  // a delta was dropped: the next full delta reconciles
	lostLog atomic.Int64 // unix ms of the last drop log line

	mu     sync.Mutex
	counts map[csCountKey]int64

	// owned by the Run goroutine (and the tests)
	key        string // LAPI key whose rows are in memory ("" = nothing loaded)
	rows       map[csKey]*csRow
	byDecision map[int64]*csRow
	nextID     int64             // 0 = read MAX(id) first
	asns       map[uint32]string // ASN labels of new rows, written with them
}

// NewCSHistory creates the history; geo may be nil (no country and ASN).
func NewCSHistory(db *DB, w *Writer, geo *GeoIP, now func() time.Time, log *slog.Logger) *CSHistory {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &CSHistory{db: db, w: w, geo: geo, now: now, log: log, queue: make(chan CSDelta, csQueueSize),
		counts: map[csCountKey]int64{}, asns: map[uint32]string{}}
}

// Record queues d without blocking. When the queue is full d is dropped; the next full delta reconciles the rows.
func (h *CSHistory) Record(d CSDelta) {
	select {
	case h.queue <- d:
	default:
		h.lost.Store(true)
		now := h.now().UnixMilli()
		if prev := h.lostLog.Load(); now-prev >= csLogEvery.Milliseconds() && h.lostLog.CompareAndSwap(prev, now) {
			h.log.Warn("crowdsec history: the queue is full, a decision change was dropped; the next full sync repairs the history")
		}
	}
}

// Count counts one event of kind (CSRefused, CSAppSecBlock, CSCaptchaSolved, CSCaptchaFailed) for hostID ("" = none)
// in the current hour.
func (h *CSHistory) Count(kind, hostID string) { h.add(h.now().UnixMilli(), kind, hostID) }

// Observe is a request observer: a request refused by a CrowdSec marker counts as CSRefused for its host.
func (h *CSHistory) Observe(r *Request) {
	if r.Blocked == BlockedCrowdSec {
		h.add(r.TS, CSRefused, r.HostID)
	}
}

func (h *CSHistory) add(ms int64, kind, hostID string) {
	switch kind {
	case CSRefused, CSAppSecBlock, CSCaptchaSolved, CSCaptchaFailed:
	default:
		return
	}
	if len(hostID) > maxField {
		hostID = ""
	}
	k := csCountKey{hour: ms - ms%hourMS, host: hostID, kind: kind}
	h.mu.Lock()
	if _, ok := h.counts[k]; ok || len(h.counts) < csMaxCountKeys {
		h.counts[k]++
	}
	h.mu.Unlock()
}

// Run stores queued deltas as they come, adds the counters every minute and prunes once a day (the first time a minute
// after the start). When ctx ends it stores what is queued within 5 s; the writer must still run then.
func (h *CSHistory) Run(ctx context.Context) {
	t := time.NewTicker(csFlushInterval)
	defer t.Stop()
	var lastPrune time.Time
	for {
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), csStopTimeout)
			defer cancel()
			for n := len(h.queue); n > 0 && sctx.Err() == nil; n-- {
				h.logErr(sctx, "store a decision change", h.apply(sctx, <-h.queue))
			}
			h.logErr(sctx, "store the counters", h.flushCounts(sctx))
			return
		case d := <-h.queue:
			h.logErr(ctx, "store a decision change", h.apply(ctx, d))
		case <-t.C:
			h.logErr(ctx, "store the counters", h.flushCounts(ctx))
			if now := h.now(); now.Sub(lastPrune) >= csPruneInterval {
				lastPrune = now
				h.logErr(ctx, "prune", h.prune(ctx))
			}
		}
	}
}

func (h *CSHistory) logErr(ctx context.Context, what string, err error) {
	if err != nil && ctx.Err() == nil {
		h.log.Error("crowdsec history: "+what+" failed", "error", err)
	}
}

// flushCounts adds the counters to an_cs_counts. Counters of a failed write are added back.
func (h *CSHistory) flushCounts(ctx context.Context) error {
	h.mu.Lock()
	counts := h.counts
	h.counts = map[csCountKey]int64{}
	h.mu.Unlock()
	if len(counts) == 0 {
		return nil
	}
	err := h.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, h.db.Rebind(`INSERT INTO an_cs_counts (hour, host_id, kind, count) VALUES (?, ?, ?, ?)
ON CONFLICT (hour, host_id, kind) DO UPDATE SET count = an_cs_counts.count + excluded.count`))
		if err != nil {
			return err
		}
		defer stmt.Close()
		for k, n := range counts {
			if _, err := stmt.ExecContext(ctx, k.hour, k.host, k.kind, n); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		h.mu.Lock()
		for k, n := range counts {
			if _, ok := h.counts[k]; ok || len(h.counts) < csMaxCountKeys {
				h.counts[k] += n
			}
		}
		h.mu.Unlock()
	}
	return err
}

// apply stores one delta in one writer transaction. On an error the memory is dropped and read again next time.
func (h *CSHistory) apply(ctx context.Context, d CSDelta) error {
	err := h.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error { return h.applyTx(ctx, tx, d) })
	if err != nil {
		h.key, h.rows, h.byDecision, h.nextID, h.asns = "", nil, nil, 0, map[uint32]string{}
		return err
	}
	if d.Full && h.lost.Swap(false) {
		h.log.Info("crowdsec history: a full sync repaired the history after dropped changes")
	}
	return nil
}

// endOpen ends every open row that cond selects at at: rows whose end time passed end as expired at that time, the
// others with reason.
func (h *CSHistory) endOpen(ctx context.Context, tx *sql.Tx, cond string, args []any, at int64, reason string) error {
	q := `UPDATE an_cs_decisions SET ended_at = CASE WHEN until_ms <= ? THEN until_ms ELSE ? END,
end_reason = CASE WHEN until_ms <= ? THEN '` + CSEndExpired + `' ELSE ? END WHERE ended_at = 0` + cond
	_, err := tx.ExecContext(ctx, h.db.Rebind(q), append([]any{at, at, at, reason}, args...)...)
	return err
}

func (h *CSHistory) applyTx(ctx context.Context, tx *sql.Tx, d CSDelta) error {
	at := d.At.UnixMilli()
	if d.Off {
		h.key, h.rows, h.byDecision = "", nil, nil
		return h.endOpen(ctx, tx, "", nil, at, CSEndStopped)
	}
	if d.LAPIKey == "" {
		return nil
	}
	if h.nextID == 0 {
		var maxID int64
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM an_cs_decisions").Scan(&maxID); err != nil {
			return fmt.Errorf("read max id: %w", err)
		}
		h.nextID = maxID + 1
	}
	if h.key != d.LAPIKey {
		if err := h.load(ctx, tx, d.LAPIKey, at); err != nil {
			return err
		}
		// one LAPI at a time: the rows of another key (an earlier URL or origin filter) end now
		if err := h.endOpen(ctx, tx, " AND lapi_key <> ?", []any{d.LAPIKey}, at, CSEndStopped); err != nil {
			return err
		}
	}

	var touched []*csRow
	touch := func(r *csRow) {
		if !r.dirty {
			r.dirty = true
			touched = append(touched, r)
		}
	}
	finish := func(r *csRow, reason string) {
		for _, id := range r.ids {
			delete(h.byDecision, id)
		}
		r.ids = nil
		if e := r.end(at); e > 0 && r.endedAt == 0 {
			r.endedAt, r.endReason = e, CSEndExpired
		} else if r.endedAt == 0 {
			r.endedAt, r.endReason = at, reason
		}
		touch(r)
	}
	unlink := func(id int64, reason string) {
		r := h.byDecision[id]
		if r == nil {
			return
		}
		delete(h.byDecision, id)
		r.ids = slices.DeleteFunc(r.ids, func(x int64) bool { return x == id })
		if len(r.ids) == 0 {
			finish(r, reason)
		}
	}

	for _, e := range d.Ended {
		unlink(e.ID, e.Reason)
	}
	var seen map[int64]struct{}
	if d.Full {
		seen = make(map[int64]struct{}, len(d.New))
	}
	for _, x := range d.New {
		if seen != nil {
			seen[x.ID] = struct{}{}
		}
		until := x.Until.UnixMilli()
		r := h.byDecision[x.ID]
		if r == nil {
			k := csKey{scope: clean(x.Scope, maxField), value: clean(x.Value, maxField), typ: clean(x.Type, maxField),
				class: CSOriginClass(x.Origin, x.Scenario), scenario: clean(x.Scenario, maxField)}
			r = h.rows[k]
			switch {
			case r == nil:
			case r.end(at) == 0: // open: one more decision of the same episode
			case r.end(at) >= at-csMergeWindow.Milliseconds(): // ended within the hour: the episode goes on
				for _, id := range r.ids {
					delete(h.byDecision, id)
				}
				r.ids, r.endedAt, r.endReason = nil, 0, ""
			default:
				r = nil
			}
			if r == nil {
				r = h.newRow(k, x, d, at)
				h.rows[k] = r
			}
			r.ids = append(r.ids, x.ID)
			h.byDecision[x.ID] = r
		}
		r.decisionID, r.lastSeen, r.untilMS, r.applied, r.skip = x.ID, at, until, x.Applied, clean(x.SkipReason, maxField)
		touch(r)
	}
	if d.Full {
		for id := range h.byDecision {
			if _, ok := seen[id]; !ok {
				unlink(id, CSEndGone)
			}
		}
	}
	if err := h.write(ctx, tx, touched); err != nil {
		return err
	}
	// rows that ended before the merge window are only in the database
	cut := at - csMergeWindow.Milliseconds()
	for k, r := range h.rows {
		if e := r.end(at); e > 0 && e < cut {
			for _, id := range r.ids {
				delete(h.byDecision, id)
			}
			delete(h.rows, k)
		}
	}
	return nil
}

// newRow creates the row of a new episode with the GeoIP data of its value (a range: of its first address).
func (h *CSHistory) newRow(k csKey, x CSDecision, d CSDelta, at int64) *csRow {
	r := &csRow{id: h.nextID, k: k, isNew: true, origin: clean(x.Origin, maxField), lapi: clean(d.LAPI, maxField), firstSeen: at}
	h.nextID++
	if h.geo != nil {
		var a netip.Addr
		v := strings.TrimSpace(x.Value)
		if p, err := netip.ParsePrefix(v); err == nil {
			a = p.Masked().Addr()
		} else if b, err := netip.ParseAddr(v); err == nil {
			a = b
		}
		if a.IsValid() {
			g := h.geo.Lookup(a.WithZone(""))
			r.country, r.asn = clean(g.Country, maxField), int64(g.ASN)
			if g.ASN != 0 && g.ASNOrg != "" && len(h.asns) < csMaxCountKeys {
				h.asns[g.ASN] = clean(g.ASNOrg, maxField) // the ASN label of the lists, written with the rows
			}
		}
	}
	return r
}

var csCols = []string{"id", "lapi_key", "lapi", "decision_id", "origin", "origin_class", "scenario", "scope", "value", "type",
	"country", "asn", "first_seen", "last_seen", "until_ms", "ended_at", "end_reason", "applied", "skip_reason"}

// write stores the touched rows: new rows in multi-row INSERTs, the others with one UPDATE each.
func (h *CSHistory) write(ctx context.Context, tx *sql.Tx, touched []*csRow) error {
	asns := h.asns
	h.asns = map[uint32]string{}
	for asn, org := range asns {
		if _, err := tx.ExecContext(ctx, h.db.Rebind(
			"INSERT INTO an_asns (asn, org) VALUES (?, ?) ON CONFLICT (asn) DO UPDATE SET org = excluded.org"), int64(asn), org); err != nil {
			return fmt.Errorf("asn: %w", err)
		}
	}
	var fresh []*csRow
	var upd *sql.Stmt
	defer func() {
		if upd != nil {
			_ = upd.Close()
		}
	}()
	for _, r := range touched {
		r.dirty = false
		if r.isNew {
			fresh = append(fresh, r)
			continue
		}
		if upd == nil {
			var err error
			if upd, err = tx.PrepareContext(ctx, h.db.Rebind(`UPDATE an_cs_decisions SET decision_id = ?, last_seen = ?, until_ms = ?,
ended_at = ?, end_reason = ?, applied = ?, skip_reason = ? WHERE id = ?`)); err != nil {
				return err
			}
		}
		if _, err := upd.ExecContext(ctx, r.decisionID, r.lastSeen, r.untilMS, r.endedAt, r.endReason, boolInt(r.applied), r.skip, r.id); err != nil {
			return fmt.Errorf("update episode: %w", err)
		}
	}
	row := "(" + placeholders(len(csCols)) + ")"
	for part := range slices.Chunk(fresh, csRowsPerInsert) {
		values := make([]string, len(part))
		args := make([]any, 0, len(part)*len(csCols))
		for i, r := range part {
			values[i] = row
			args = append(args, r.id, h.key, r.lapi, r.decisionID, r.origin, r.k.class, r.k.scenario, r.k.scope, r.k.value, r.k.typ,
				r.country, r.asn, r.firstSeen, r.lastSeen, r.untilMS, r.endedAt, r.endReason, boolInt(r.applied), r.skip)
			r.isNew = false
		}
		stmt := "INSERT INTO an_cs_decisions (" + strings.Join(csCols, ", ") + ") VALUES " + strings.Join(values, ",")
		if _, err := tx.ExecContext(ctx, h.db.Rebind(stmt), args...); err != nil {
			return fmt.Errorf("insert episodes: %w", err)
		}
	}
	return nil
}

// load reads the open rows of key and those that ended within the merge window; open rows whose end time passed are
// ended as expired first.
func (h *CSHistory) load(ctx context.Context, tx *sql.Tx, key string, at int64) error {
	if _, err := tx.ExecContext(ctx, h.db.Rebind(`UPDATE an_cs_decisions SET ended_at = until_ms, end_reason = '`+CSEndExpired+`'
WHERE lapi_key = ? AND ended_at = 0 AND until_ms <= ?`), key, at); err != nil {
		return fmt.Errorf("expire episodes: %w", err)
	}
	rs, err := tx.QueryContext(ctx, h.db.Rebind(`SELECT id, decision_id, scope, value, type, origin_class, scenario, last_seen, until_ms,
ended_at, end_reason, applied, skip_reason FROM an_cs_decisions WHERE lapi_key = ? AND (ended_at = 0 OR ended_at >= ?) ORDER BY id`),
		key, at-csMergeWindow.Milliseconds())
	if err != nil {
		return fmt.Errorf("load episodes: %w", err)
	}
	rows, byDecision := map[csKey]*csRow{}, map[int64]*csRow{}
	for rs.Next() {
		r := &csRow{}
		var applied int
		if err := rs.Scan(&r.id, &r.decisionID, &r.k.scope, &r.k.value, &r.k.typ, &r.k.class, &r.k.scenario, &r.lastSeen, &r.untilMS,
			&r.endedAt, &r.endReason, &applied, &r.skip); err != nil {
			_ = rs.Close()
			return err
		}
		r.applied = applied != 0
		if old := rows[r.k]; old != nil && old.endedAt == 0 && r.endedAt != 0 {
			continue // the open row of a key wins over an ended one
		}
		if old := rows[r.k]; old != nil {
			for _, id := range old.ids {
				delete(byDecision, id)
			}
		}
		if r.endedAt == 0 {
			r.ids = []int64{r.decisionID}
			byDecision[r.decisionID] = r
		}
		rows[r.k] = r
	}
	if err := errors.Join(rs.Err(), rs.Close()); err != nil {
		return err
	}
	h.key, h.rows, h.byDecision = key, rows, byDecision
	return nil
}

// prune ends the open rows whose end time passed (expired), deletes rows that ended or were last seen more than 30
// days ago and, above 1 000 000 rows, the oldest ended rows, and drops counters older than 30 days. Every chunk of at
// most 5000 rows is one writer transaction. The memory is read again afterwards.
func (h *CSHistory) prune(ctx context.Context) error {
	now := h.now().UnixMilli()
	cut := now - csKeep.Milliseconds()
	defer func() { h.key, h.rows, h.byDecision = "", nil, nil }()
	chunk := func(q string, args ...any) error {
		for {
			var n int64
			err := h.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
				res, err := tx.ExecContext(ctx, h.db.Rebind(q), args...)
				if err != nil {
					return err
				}
				n, err = res.RowsAffected()
				return err
			})
			if err != nil || n < csChunk {
				return err
			}
		}
	}
	if err := chunk(`UPDATE an_cs_decisions SET ended_at = until_ms, end_reason = '`+CSEndExpired+`' WHERE id IN (
SELECT id FROM an_cs_decisions WHERE ended_at = 0 AND until_ms <= ? LIMIT `+strconv.Itoa(csChunk)+`)`, now); err != nil {
		return fmt.Errorf("expire: %w", err)
	}
	if err := chunk(`DELETE FROM an_cs_decisions WHERE id IN (SELECT id FROM an_cs_decisions WHERE (ended_at > 0 AND ended_at < ?)
OR last_seen < ? LIMIT `+strconv.Itoa(csChunk)+`)`, cut, cut); err != nil {
		return fmt.Errorf("delete old episodes: %w", err)
	}
	for {
		var total int64
		if err := h.db.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM an_cs_decisions").Scan(&total); err != nil {
			return err
		}
		if total <= csMaxRows {
			break
		}
		n := min(total-csMaxRows, csChunk)
		var deleted int64
		err := h.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, h.db.Rebind(`DELETE FROM an_cs_decisions WHERE id IN (SELECT id FROM an_cs_decisions
WHERE ended_at > 0 ORDER BY ended_at, id LIMIT ?)`), n)
			if err != nil {
				return err
			}
			deleted, err = res.RowsAffected()
			return err
		})
		if err != nil {
			return fmt.Errorf("cap episodes: %w", err)
		}
		if deleted == 0 {
			break // only open rows are left
		}
	}
	return h.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, h.db.Rebind("DELETE FROM an_cs_counts WHERE hour < ?"), cut)
		return err
	})
}

// --- queries ---

// CSKPIs are the numbers of a range: ActiveBans now, the rest within the range.
type CSKPIs struct {
	ActiveBans, NewBans, Refused, AppSecBlocks, CaptchaSolved, CaptchaFailed int64
}

// CSPoint is one bucket; T is its start (unix ms).
type CSPoint struct{ T, Count int64 }

// CSSeries are the new ban episodes of one origin class per bucket.
type CSSeries struct {
	OriginClass string
	Points      []CSPoint
}

// CSCount is one entry of a top list.
type CSCount struct {
	Key   string
	Count int64
}

// CSASNCount is one autonomous system of the top list.
type CSASNCount struct {
	ASN   int64
	Org   string
	Count int64
}

// CSSummary is the answer of Summary.
type CSSummary struct {
	From, To     int64
	Step         string
	KPIs         CSKPIs
	BansOverTime []CSSeries
	Countries    []CSCount // decisions active in the range by country
	Scenarios    []CSCount
	Origins      []CSCount // decisions active in the range by origin class (capi, crowdsec, cscli, lists:<name>, npme, …)
	ASNs         []CSASNCount
	Hosts        []CSCount // hosts by requests refused by CrowdSec markers ("_" = default server)
}

// CSFilter selects history rows. Empty fields match all; Active nil = both; Cursor is next_cursor of the previous page.
type CSFilter struct {
	Country, Scenario, OriginClass, Type, Q string
	Active                                  *bool
	Cursor                                  string
	Limit                                   int // 0 = 100, at most 500
}

// CSItem is one history row. An open row whose end time passed is shown as ended (expired) at that time.
type CSItem struct {
	ID, DecisionID                                       int64
	LAPIKey, Origin, OriginClass, Scenario, Scope, Value string
	Type, Country                                        string
	ASN                                                  int64
	ASNOrg                                               string
	FirstSeen, LastSeen, Until, EndedAt                  int64
	EndReason                                            string
	Applied                                              bool
	SkipReason                                           string
	Active                                               bool
}

// CSPage is one page of List; NextCursor is empty on the last page.
type CSPage struct {
	Items      []CSItem
	NextCursor string
}

var csSteps = map[string]int64{"hour": hourMS, "day": dayMS}

// csRun calls fn with the query timeout and turns its expiry into ErrQueryTimeout.
func csRun(ctx context.Context, fn func(ctx context.Context) error) error {
	qctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := fn(qctx)
	if err != nil && ctx.Err() == nil && errors.Is(qctx.Err(), context.DeadlineExceeded) {
		return ErrQueryTimeout
	}
	return err
}

func (h *CSHistory) each(ctx context.Context, q string, args []any, scan func(*sql.Rows) error) error {
	rs, err := h.db.R.QueryContext(ctx, h.db.Rebind(q), args...)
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

// csOverlap selects rows whose episode overlaps [from, to): arguments to, from, from.
const csOverlap = `first_seen < ? AND ((ended_at > 0 AND ended_at >= ?) OR (ended_at = 0 AND until_ms >= ?))`

// Summary returns the KPIs, the new ban episodes per step bucket (hour or day, UTC) by origin class and the top lists
// of [from, to). Counters are stored every minute, so the last minute may be missing.
func (h *CSHistory) Summary(ctx context.Context, from, to time.Time, step string) (CSSummary, error) {
	stepMS, ok := csSteps[step]
	if !ok {
		return CSSummary{}, &hosts.ValidationError{Field: "step", Reason: "must be hour or day"}
	}
	f, t, now := from.UnixMilli(), to.UnixMilli(), h.now().UnixMilli()
	if t <= f {
		return CSSummary{}, &hosts.ValidationError{Field: "from", Reason: "must be before to"}
	}
	out := CSSummary{From: f, To: t, Step: step, BansOverTime: []CSSeries{}, Countries: []CSCount{}, Scenarios: []CSCount{},
		Origins: []CSCount{}, ASNs: []CSASNCount{}, Hosts: []CSCount{}}
	err := csRun(ctx, func(ctx context.Context) error {
		k := &out.KPIs
		if err := h.db.R.QueryRowContext(ctx, h.db.Rebind(`SELECT COUNT(*) FROM an_cs_decisions WHERE ended_at = 0 AND until_ms > ?
AND LOWER(type) = 'ban'`), now).Scan(&k.ActiveBans); err != nil {
			return err
		}
		start := f - f%stepMS
		series := map[string]map[int64]int64{}
		if err := h.each(ctx, `SELECT origin_class, (first_seen / ?) * ?, COUNT(*) FROM an_cs_decisions
WHERE LOWER(type) = 'ban' AND first_seen >= ? AND first_seen < ? GROUP BY 1, 2`, []any{stepMS, stepMS, f, t}, func(rs *sql.Rows) error {
			var class string
			var b, n int64
			if err := rs.Scan(&class, &b, &n); err != nil {
				return err
			}
			if series[class] == nil {
				series[class] = map[int64]int64{}
			}
			series[class][b] += n
			k.NewBans += n
			return nil
		}); err != nil {
			return err
		}
		classes := make([]string, 0, len(series))
		for c := range series {
			classes = append(classes, c)
		}
		slices.Sort(classes)
		for _, c := range classes {
			s := CSSeries{OriginClass: c, Points: []CSPoint{}}
			for b := start; b < t; b += stepMS {
				s.Points = append(s.Points, CSPoint{T: b, Count: series[c][b]})
			}
			out.BansOverTime = append(out.BansOverTime, s)
		}
		hf := f - f%hourMS
		if err := h.each(ctx, `SELECT kind, COALESCE(SUM(count), 0) FROM an_cs_counts WHERE hour >= ? AND hour < ? GROUP BY kind`,
			[]any{hf, t}, func(rs *sql.Rows) error {
				var kind string
				var n int64
				if err := rs.Scan(&kind, &n); err != nil {
					return err
				}
				switch kind {
				case CSRefused:
					k.Refused = n
				case CSAppSecBlock:
					k.AppSecBlocks = n
				case CSCaptchaSolved:
					k.CaptchaSolved = n
				case CSCaptchaFailed:
					k.CaptchaFailed = n
				}
				return nil
			}); err != nil {
			return err
		}
		top := func(col string, dst *[]CSCount) error {
			return h.each(ctx, `SELECT `+col+`, COUNT(*) FROM an_cs_decisions WHERE `+csOverlap+` AND `+col+` <> ''
GROUP BY `+col+` ORDER BY 2 DESC, 1 LIMIT `+strconv.Itoa(csTop), []any{t, f, f}, func(rs *sql.Rows) error {
				var c CSCount
				if err := rs.Scan(&c.Key, &c.Count); err != nil {
					return err
				}
				*dst = append(*dst, c)
				return nil
			})
		}
		if err := top("country", &out.Countries); err != nil {
			return err
		}
		if err := top("scenario", &out.Scenarios); err != nil {
			return err
		}
		if err := top("origin_class", &out.Origins); err != nil {
			return err
		}
		if err := h.each(ctx, `SELECT d.asn, COALESCE(MAX(a.org), ''), COUNT(*) FROM an_cs_decisions d LEFT JOIN an_asns a ON a.asn = d.asn
WHERE `+strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(csOverlap, "first_seen", "d.first_seen"), "ended_at", "d.ended_at"), "until_ms", "d.until_ms")+
			` AND d.asn <> 0 GROUP BY d.asn ORDER BY 3 DESC, 1 LIMIT `+strconv.Itoa(csTop), []any{t, f, f}, func(rs *sql.Rows) error {
			var a CSASNCount
			if err := rs.Scan(&a.ASN, &a.Org, &a.Count); err != nil {
				return err
			}
			out.ASNs = append(out.ASNs, a)
			return nil
		}); err != nil {
			return err
		}
		return h.each(ctx, `SELECT host_id, COALESCE(SUM(count), 0) FROM an_cs_counts WHERE kind = ? AND hour >= ? AND hour < ?
GROUP BY host_id ORDER BY 2 DESC, 1 LIMIT `+strconv.Itoa(csTop), []any{CSRefused, hf, t}, func(rs *sql.Rows) error {
			var c CSCount
			if err := rs.Scan(&c.Key, &c.Count); err != nil {
				return err
			}
			if c.Key == "" {
				c.Key = "_"
			}
			out.Hosts = append(out.Hosts, c)
			return nil
		})
	})
	return out, err
}

func csText(field, v string, max int) error {
	if len(v) > max || !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
		return &hosts.ValidationError{Field: field, Reason: fmt.Sprintf("must be valid text of at most %d bytes without NUL", max)}
	}
	return nil
}

// likeEscape escapes \, % and _ for LIKE … ESCAPE '\'.
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// List returns history rows newest first (first_seen, then id). Validation errors are *hosts.ValidationError.
func (h *CSHistory) List(ctx context.Context, f CSFilter) (CSPage, error) {
	for _, x := range []struct{ field, v string }{{"country", f.Country}, {"scenario", f.Scenario}, {"origin_class", f.OriginClass},
		{"type", f.Type}} {
		if err := csText(x.field, x.v, csMaxText); err != nil {
			return CSPage{}, err
		}
	}
	if err := csText("q", f.Q, csMaxValue); err != nil {
		return CSPage{}, err
	}
	limit := cmp.Or(f.Limit, csListDefault)
	if limit < 1 || limit > csListMax {
		return CSPage{}, &hosts.ValidationError{Field: "limit", Reason: "must be between 1 and 500"}
	}
	now := h.now().UnixMilli()
	var conds []string
	var args []any
	eq := func(col, v string) {
		if v != "" {
			conds = append(conds, col+" = ?")
			args = append(args, v)
		}
	}
	eq("d.country", f.Country)
	eq("d.scenario", f.Scenario)
	eq("d.origin_class", f.OriginClass)
	if f.Type != "" {
		conds = append(conds, "LOWER(d.type) = ?")
		args = append(args, strings.ToLower(f.Type))
	}
	if f.Q != "" {
		conds = append(conds, `LOWER(d.value) LIKE ? ESCAPE '\'`)
		args = append(args, "%"+likeEscape(strings.ToLower(f.Q))+"%")
	}
	if f.Active != nil {
		if *f.Active {
			conds = append(conds, "d.ended_at = 0 AND d.until_ms > ?")
		} else {
			conds = append(conds, "(d.ended_at > 0 OR d.until_ms <= ?)")
		}
		args = append(args, now)
	}
	if f.Cursor != "" {
		a, b, ok := strings.Cut(f.Cursor, ".")
		fs, err1 := strconv.ParseInt(a, 10, 64)
		id, err2 := strconv.ParseInt(b, 10, 64)
		if !ok || err1 != nil || err2 != nil {
			return CSPage{}, &hosts.ValidationError{Field: "cursor", Reason: "must be next_cursor of the previous page"}
		}
		conds = append(conds, "(d.first_seen < ? OR (d.first_seen = ? AND d.id < ?))")
		args = append(args, fs, fs, id)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	page := CSPage{Items: []CSItem{}}
	err := csRun(ctx, func(ctx context.Context) error {
		return h.each(ctx, `SELECT d.id, d.decision_id, d.lapi_key, d.origin, d.origin_class, d.scenario, d.scope, d.value, d.type,
d.country, d.asn, COALESCE(a.org, ''), d.first_seen, d.last_seen, d.until_ms, d.ended_at, d.end_reason, d.applied, d.skip_reason
FROM an_cs_decisions d LEFT JOIN an_asns a ON a.asn = d.asn`+where+` ORDER BY d.first_seen DESC, d.id DESC LIMIT `+strconv.Itoa(limit+1),
			args, func(rs *sql.Rows) error {
				var x CSItem
				var applied int
				if err := rs.Scan(&x.ID, &x.DecisionID, &x.LAPIKey, &x.Origin, &x.OriginClass, &x.Scenario, &x.Scope, &x.Value, &x.Type,
					&x.Country, &x.ASN, &x.ASNOrg, &x.FirstSeen, &x.LastSeen, &x.Until, &x.EndedAt, &x.EndReason, &applied, &x.SkipReason); err != nil {
					return err
				}
				x.Applied = applied != 0
				if x.EndedAt == 0 && x.Until <= now {
					x.EndedAt, x.EndReason = x.Until, CSEndExpired
				}
				x.Active = x.EndedAt == 0
				page.Items = append(page.Items, x)
				return nil
			})
	})
	if err != nil {
		return CSPage{}, err
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1]
		page.NextCursor = strconv.FormatInt(last.FirstSeen, 10) + "." + strconv.FormatInt(last.ID, 10)
	}
	return page, nil
}

// csItemCols are the columns of a CSItem (table alias d, an_asns a).
const csItemCols = `d.id, d.decision_id, d.lapi_key, d.origin, d.origin_class, d.scenario, d.scope, d.value, d.type,
d.country, d.asn, COALESCE(a.org, ''), d.first_seen, d.last_seen, d.until_ms, d.ended_at, d.end_reason, d.applied, d.skip_reason`

// scanCSItem reads one row of csItemCols; an open row whose end time passed is shown as ended (expired) at that time.
func scanCSItem(rs *sql.Rows, now int64) (CSItem, error) {
	var x CSItem
	var applied int
	if err := rs.Scan(&x.ID, &x.DecisionID, &x.LAPIKey, &x.Origin, &x.OriginClass, &x.Scenario, &x.Scope, &x.Value, &x.Type,
		&x.Country, &x.ASN, &x.ASNOrg, &x.FirstSeen, &x.LastSeen, &x.Until, &x.EndedAt, &x.EndReason, &applied, &x.SkipReason); err != nil {
		return CSItem{}, err
	}
	x.Applied = applied != 0
	if x.EndedAt == 0 && x.Until <= now {
		x.EndedAt, x.EndReason = x.Until, CSEndExpired
	}
	x.Active = x.EndedAt == 0
	return x, nil
}

// ForValues returns every history row whose value is one of values (exact text: an address or a range), oldest
// first, in chunks of 500 values. Values longer than 128 bytes match nothing.
func (h *CSHistory) ForValues(ctx context.Context, values []string) ([]CSItem, error) {
	vals := make([]string, 0, len(values))
	for _, v := range values {
		if v != "" && len(v) <= csMaxValue && utf8.ValidString(v) && !strings.ContainsRune(v, 0) {
			vals = append(vals, v)
		}
	}
	slices.Sort(vals)
	vals = slices.Compact(vals)
	now := h.now().UnixMilli()
	out := []CSItem{}
	err := csRun(ctx, func(ctx context.Context) error {
		for chunk := range slices.Chunk(vals, 500) {
			args := make([]any, len(chunk))
			for i, v := range chunk {
				args[i] = v
			}
			err := h.each(ctx, `SELECT `+csItemCols+` FROM an_cs_decisions d LEFT JOIN an_asns a ON a.asn = d.asn WHERE d.value IN (`+
				placeholders(len(args))+`)`, args, func(rs *sql.Rows) error {
				x, err := scanCSItem(rs, now)
				if err != nil {
					return err
				}
				out = append(out, x)
				return nil
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b CSItem) int { return cmp.Or(cmp.Compare(a.FirstSeen, b.FirstSeen), cmp.Compare(a.ID, b.ID)) })
	return out, nil
}
