package analytics

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

// Row is one request ready to be stored.
type Row struct {
	Request
	IP       string // stored IP text: full address, CIDR or ""
	IPState  int    // 0 full, 1 truncated, 2 none
	IPAnonAt int64  // unix ms when the IP gets truncated, 0 = never
	// FwdIP is Request.ForwardedIP with the same privacy treatment as IP ("" where IP is not stored, the /24 or /48
	// where IP is truncated); FwdKind is Request.Forwarded when FwdIP is set. Internal: never in API answers.
	FwdIP, FwdKind string
	Geo
	Client
	Visitor int64

	history bool // queued by EnqueueWait: not counted in the ingest lag
}

const (
	queueSize     = 20000
	batchSize     = 1000
	flushInterval = time.Second
	rowsPerInsert = 100 // 37 columns: 3700 parameters per statement (Postgres limit 65535)
	maxCache      = 100000
	flushTimeout  = 30 * time.Second
	// finalFlushTimeout bounds the flush after Run's ctx ended (docker stop waits 10 s by default, see README).
	finalFlushTimeout = 8 * time.Second
	// historyQueueMax is the queue fill up to which EnqueueWait adds rows: the
	// rest of the queue stays free for live rows.
	historyQueueMax = queueSize / 2
	historyWait     = 10 * time.Millisecond
)

// errWriterStopped is returned by Exec after Run has returned.
var errWriterStopped = errors.New("analytics writer stopped")

type execReq struct {
	ctx context.Context
	fn  func(ctx context.Context, tx *sql.Tx) error
	res chan error
}

// Writer is the only writer of the analytics database. Rows are stored in
// batches; other write jobs run on the same goroutine through Exec.
type Writer struct {
	db    *DB
	m     *metrics.Metrics
	log   *slog.Logger
	rows  chan Row
	execs chan execReq
	done  chan struct{}

	// Owned by the Run goroutine.
	loaded                                            bool
	nextReq, nextDomain, nextPath, nextAgent, nextRef int64
	domains                                           map[string]int64
	paths, agents, refs                               map[int64]int64 // text hash → id
	asns                                              map[uint32]string
	nextError                                         int64 // 0 = not loaded yet (StoreErrors)
	lastErrLog                                        time.Time
	shutdownDrops                                     int
}

func NewWriter(db *DB, m *metrics.Metrics, log *slog.Logger) *Writer {
	if log == nil {
		log = slog.Default()
	}
	w := &Writer{
		db: db, m: m, log: log,
		rows:  make(chan Row, queueSize),
		execs: make(chan execReq),
		done:  make(chan struct{}),
	}
	w.ResetDictionaries()
	return w
}

// Enqueue queues r without blocking. It returns false and counts a
// queue_full drop when the queue is full.
func (w *Writer) Enqueue(r Row) bool {
	select {
	case w.rows <- r:
		return true
	default:
		w.m.IngestDropped("queue_full")
		return false
	}
}

// EnqueueWait queues a history row. It waits while the queue is at least half
// full, so live rows (Enqueue) always find the other half free and the live
// path never waits for history rows. It returns ctx.Err() when ctx ends and an
// error when the writer has stopped. A queued row that a failed batch loses is
// counted as dropped (reason write) like a live row.
func (w *Writer) EnqueueWait(ctx context.Context, r Row) error {
	r.history = true
	var t *time.Timer
	for {
		select {
		case <-w.done:
			return errWriterStopped
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if len(w.rows) < historyQueueMax {
			select {
			case w.rows <- r:
				return nil
			default:
			}
		}
		if t == nil {
			t = time.NewTimer(historyWait)
			defer t.Stop()
		} else {
			t.Reset(historyWait)
		}
		select {
		case <-w.done:
			return errWriterStopped
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Run stores queued rows every second or every 1000 rows and runs Exec
// calls. When ctx ends it stores the rows still queued and returns. This final
// flush (with a batch that is stored at that moment) ends at most 8 s after
// ctx ended; rows not stored by then are counted as dropped (reason
// shutdown). Rows enqueued after Run returned are lost: stop the producers
// (Pipeline.Serve) before cancelling ctx.
func (w *Writer) Run(ctx context.Context) {
	defer close(w.done)
	// fctx bounds every batch; it is cancelled finalFlushTimeout after ctx ended.
	fctx, fcancel := context.WithCancel(context.WithoutCancel(ctx))
	defer fcancel()
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(finalFlushTimeout, fcancel) })
	defer stop()

	t := time.NewTicker(flushInterval)
	defer t.Stop()
	batch := make([]Row, 0, batchSize)
	flush := func() {
		if len(batch) > 0 {
			w.flush(fctx, batch)
			batch = batch[:0]
		}
	}
	// drain moves the rows queued now into the batch.
	drain := func() {
		for n := len(w.rows); n > 0; n-- {
			batch = append(batch, <-w.rows)
			if len(batch) >= batchSize {
				flush()
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			drain()
			flush()
			if w.shutdownDrops > 0 {
				w.log.Error("analytics: the final flush ran out of time, rows dropped", "rows", w.shutdownDrops)
			}
			return
		case r := <-w.rows:
			batch = append(batch, r)
			if len(batch) >= batchSize {
				flush()
			}
		case <-t.C:
			flush()
		case e := <-w.execs:
			drain()
			flush()
			e.res <- w.runExec(e)
		}
	}
}

// Exec runs fn in its own transaction on the writer goroutine, after the rows
// queued before the call are stored. It blocks until fn is done or ctx ends.
// fn must not call Exec (also not through Salts.For or Salts.Rotate): the
// nested call waits for the writer goroutine that runs fn and deadlocks.
func (w *Writer) Exec(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	e := execReq{ctx: ctx, fn: fn, res: make(chan error, 1)}
	select {
	case w.execs <- e:
	case <-w.done:
		return errWriterStopped
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-e.res:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *Writer) runExec(e execReq) (err error) {
	if err := e.ctx.Err(); err != nil {
		return err // the caller gave up while the rows were stored
	}
	tx, err := w.db.W.BeginTx(e.ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			err = fmt.Errorf("analytics exec panic: %v", p)
		}
	}()
	if err := e.fn(e.ctx, tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ResetDictionaries clears the in-memory dictionary caches, so the next
// lookups read the database. Call it only inside Exec (after deleting
// dictionary rows). The ID counters stay: they only grow.
func (w *Writer) ResetDictionaries() {
	w.domains = map[string]int64{}
	w.paths = map[int64]int64{}
	w.agents = map[int64]int64{}
	w.refs = map[int64]int64{}
	w.asns = map[uint32]string{}
}

// load reads the next free IDs. The next request ID is also above the rollup
// watermark: after retention deleted all raw rows, new rows must still get IDs
// the rollup has not passed yet.
func (w *Writer) load(ctx context.Context) error {
	if w.loaded {
		return nil
	}
	for _, x := range []struct {
		table string
		next  *int64
	}{
		{"an_requests", &w.nextReq}, {"an_domains", &w.nextDomain}, {"an_paths", &w.nextPath},
		{"an_agents", &w.nextAgent}, {"an_referrers", &w.nextRef},
	} {
		var maxID int64
		if err := w.db.W.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM "+x.table).Scan(&maxID); err != nil {
			return fmt.Errorf("read max id of %s: %w", x.table, err)
		}
		*x.next = maxID + 1
	}
	var v string
	err := w.db.W.QueryRowContext(ctx, w.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), kvRollupLastID).Scan(&v)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return fmt.Errorf("read rollup watermark: %w", err)
	default:
		if last, perr := strconv.ParseInt(strings.TrimSpace(v), 10, 64); perr == nil && last >= w.nextReq {
			w.nextReq = last + 1
		}
	}
	w.loaded = true
	return nil
}

// batchDicts holds the dictionary entries resolved in one batch. They go into
// the caches only after the commit, so a failed batch leaves no IDs behind.
type batchDicts struct {
	domains             map[string]int64
	paths, agents, refs map[int64]int64
	asns                map[uint32]string
}

// flush stores batch within flushTimeout. ctx is cancelled only when the
// final flush ran out of time: the rows are then counted as dropped with
// reason shutdown, without trying the database.
func (w *Writer) flush(ctx context.Context, batch []Row) {
	if ctx.Err() != nil {
		w.dropShutdown(len(batch))
		return
	}
	fctx, cancel := context.WithTimeout(ctx, flushTimeout)
	defer cancel()
	// The ingest lag counts live rows only: history rows are old on purpose.
	oldest, live := int64(0), false
	for _, r := range batch {
		if !r.history && (!live || r.TS < oldest) {
			oldest, live = r.TS, true
		}
	}
	if err := w.store(fctx, batch); err != nil {
		// The commit may have succeeded although it reported an error: read
		// the IDs from the database again before the next batch.
		w.loaded = false
		if ctx.Err() != nil {
			w.dropShutdown(len(batch))
			return
		}
		for range batch {
			w.m.IngestDropped("write")
		}
		if time.Since(w.lastErrLog) >= time.Minute {
			w.lastErrLog = time.Now()
			w.log.Error("analytics: store batch failed, rows dropped", "rows", len(batch), "error", err)
		}
	}
	if live {
		w.m.SetIngestLag(float64(time.Now().UnixMilli()-oldest) / 1000)
	}
}

// dropShutdown counts n rows that the final flush could not store in time.
func (w *Writer) dropShutdown(n int) {
	w.shutdownDrops += n
	for range n {
		w.m.IngestDropped("shutdown")
	}
}

func (w *Writer) store(ctx context.Context, batch []Row) (err error) {
	if err := w.load(ctx); err != nil {
		return err
	}
	saved := [5]int64{w.nextReq, w.nextDomain, w.nextPath, w.nextAgent, w.nextRef}
	d := batchDicts{domains: map[string]int64{}, paths: map[int64]int64{}, agents: map[int64]int64{}, refs: map[int64]int64{}, asns: map[uint32]string{}}
	tx, err := w.db.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
			w.nextReq, w.nextDomain, w.nextPath, w.nextAgent, w.nextRef = saved[0], saved[1], saved[2], saved[3], saved[4]
		}
	}()

	args := make([]any, 0, rowsPerInsert*len(requestCols))
	n := 0
	for i := range batch {
		r := &batch[i]
		ids, err := w.resolve(ctx, tx, &d, r)
		if err != nil {
			return err
		}
		args = append(args, w.nextReq, r.TS, r.HostID, ids.domain, r.Method, ids.path, r.Query,
			r.Status, r.Proto, r.BytesOut, r.BytesIn, r.RequestMS, r.UpstreamMS,
			r.UpstreamAddr, r.UpstreamStatus, boolInt(r.UpstreamError), r.IP, r.IPState, r.IPAnonAt,
			r.Country, r.Region, r.City, int64(r.ASN), ids.agent, ids.ref, r.TLS,
			r.Cache, r.RequestID, r.CFRay, r.Visitor, boolInt(r.Bot), boolInt(r.LongLived), r.FwdIP, r.FwdKind,
			r.Traffic, r.BlockClass, r.Rule)
		w.nextReq++
		n++
		if n == rowsPerInsert || i == len(batch)-1 {
			if _, err := tx.ExecContext(ctx, w.insertRequests(n), args...); err != nil {
				return fmt.Errorf("insert requests: %w", err)
			}
			args, n = args[:0], 0
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	mergeCache(&w.domains, d.domains)
	mergeCache(&w.paths, d.paths)
	mergeCache(&w.agents, d.agents)
	mergeCache(&w.refs, d.refs)
	mergeCache(&w.asns, d.asns)
	return nil
}

var requestCols = []string{"id", "ts", "host_id", "domain_id", "method", "path_id", "query",
	"status", "proto", "bytes_out", "bytes_in", "request_ms", "upstream_ms",
	"upstream_addr", "upstream_status", "upstream_error", "ip", "ip_state", "ip_anon_at",
	"country", "region", "city", "asn", "agent_id", "referrer_id", "tls",
	"cache", "request_id", "cf_ray", "visitor", "bot", "long_lived", "fwd_ip", "fwd_kind", "traffic", "blocked", "rule"}

// insertRequests returns the INSERT statement for n rows.
func (w *Writer) insertRequests(n int) string {
	row := "(" + strings.TrimSuffix(strings.Repeat("?,", len(requestCols)), ",") + ")"
	var b strings.Builder
	b.WriteString("INSERT INTO an_requests (" + strings.Join(requestCols, ", ") + ") VALUES ")
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(row)
	}
	return w.db.Rebind(b.String())
}

type rowIDs struct{ domain, path, agent, ref int64 }

// resolve returns the dictionary IDs of r, inserting new entries in tx.
func (w *Writer) resolve(ctx context.Context, tx *sql.Tx, d *batchDicts, r *Row) (rowIDs, error) {
	var ids rowIDs
	var err error

	if id, ok := w.domains[r.Domain]; ok {
		ids.domain = id
	} else if id, ok := d.domains[r.Domain]; ok {
		ids.domain = id
	} else {
		ids.domain, err = w.lookupOrInsert(ctx, tx, &w.nextDomain,
			"SELECT id FROM an_domains WHERE name = ?", []any{r.Domain},
			"INSERT INTO an_domains (id, name) VALUES (?, ?)", []any{r.Domain})
		if err != nil {
			return ids, fmt.Errorf("domain: %w", err)
		}
		d.domains[r.Domain] = ids.domain
	}

	h := textHash(r.Path)
	if ids.path, err = w.hashed(ctx, tx, w.paths, d.paths, &w.nextPath, h, "an_paths",
		"INSERT INTO an_paths (id, hash, path) VALUES (?, ?, ?)", []any{r.Path}); err != nil {
		return ids, fmt.Errorf("path: %w", err)
	}

	h = textHash(r.UA)
	if ids.agent, err = w.hashed(ctx, tx, w.agents, d.agents, &w.nextAgent, h, "an_agents",
		"INSERT INTO an_agents (id, hash, ua, browser, os, device, bot) VALUES (?, ?, ?, ?, ?, ?, ?)",
		[]any{r.UA, r.Browser, r.OS, r.Device, boolInt(r.Bot)}); err != nil {
		return ids, fmt.Errorf("agent: %w", err)
	}

	if r.Referrer != "" {
		h = textHash(r.Referrer)
		if ids.ref, err = w.hashed(ctx, tx, w.refs, d.refs, &w.nextRef, h, "an_referrers",
			"INSERT INTO an_referrers (id, hash, url, domain) VALUES (?, ?, ?, ?)",
			[]any{r.Referrer, r.ReferrerDomain}); err != nil {
			return ids, fmt.Errorf("referrer: %w", err)
		}
	}

	if r.ASN != 0 {
		org, ok := w.asns[r.ASN]
		if o, ok2 := d.asns[r.ASN]; ok2 {
			org, ok = o, true
		}
		if !ok || org != r.ASNOrg {
			if _, err := tx.ExecContext(ctx, w.db.Rebind(
				"INSERT INTO an_asns (asn, org) VALUES (?, ?) ON CONFLICT (asn) DO UPDATE SET org = excluded.org"),
				int64(r.ASN), r.ASNOrg); err != nil {
				return ids, fmt.Errorf("asn: %w", err)
			}
			d.asns[r.ASN] = r.ASNOrg
		}
	}
	return ids, nil
}

// hashed resolves a dictionary entry keyed by text hash.
func (w *Writer) hashed(ctx context.Context, tx *sql.Tx, cache, batch map[int64]int64, next *int64, h int64,
	table, insert string, values []any) (int64, error) {
	if id, ok := cache[h]; ok {
		return id, nil
	}
	if id, ok := batch[h]; ok {
		return id, nil
	}
	id, err := w.lookupOrInsert(ctx, tx, next, "SELECT id FROM "+table+" WHERE hash = ?", []any{h},
		insert, append([]any{h}, values...))
	if err != nil {
		return 0, err
	}
	batch[h] = id
	return id, nil
}

// lookupOrInsert returns the ID of an existing entry or inserts one with the
// next free ID. insertArgs are the values after the ID.
func (w *Writer) lookupOrInsert(ctx context.Context, tx *sql.Tx, next *int64, sel string, selArgs []any,
	insert string, insertArgs []any) (int64, error) {
	var id int64
	err := tx.QueryRowContext(ctx, w.db.Rebind(sel), selArgs...).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	id = *next
	if _, err := tx.ExecContext(ctx, w.db.Rebind(insert), append([]any{id}, insertArgs...)...); err != nil {
		return 0, err
	}
	*next = id + 1
	return id, nil
}

// mergeCache adds the entries of a committed batch; a cache that would grow
// past maxCache is cleared first.
func mergeCache[K comparable, V any](cache *map[K]V, add map[K]V) {
	if len(add) == 0 {
		return
	}
	if len(*cache)+len(add) > maxCache {
		*cache = make(map[K]V, len(add))
	}
	for k, v := range add {
		(*cache)[k] = v
	}
}

// textHash is the first 8 bytes of SHA-256 of s as int64 (dictionary key).
func textHash(s string) int64 {
	sum := sha256.Sum256([]byte(s))
	return int64(binary.BigEndian.Uint64(sum[:8]))
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
