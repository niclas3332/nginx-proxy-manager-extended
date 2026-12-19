package uptime

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	writerQueue    = 1024
	writerBatch    = 100
	writerInterval = 2 * time.Second
	writerTimeout  = 30 * time.Second // one batch
	writerFinal    = 5 * time.Second  // the rest at shutdown
	writerAttempts = 5                // tries of a failed batch (one per tick)
)

// record is everything one check (or one pause, resume or late notification) changes.
type record struct {
	Monitor  Monitor   // snapshot with the new state columns
	Result   *Result   // nil: only the monitor row changes
	Open     *Incident // wentDown
	CloseID  string    // wentUp or paused; closed at Monitor.StateSince
	NotifyID string    // flap guard expired for an open incident
	Paused   bool      // the monitor was paused or resumed
	Publish  []events.Event
	Resolve  [][2]string // (type, key) pairs, called before Publish
}

// writer stores the records of the scheduler in batches (Ruling 16). It is the only writer of monitor state,
// results, hourly rows and incidents; events are published after the commit. A batch whose transaction failed is
// kept and tried again on the next tick, at most writerAttempts times, then dropped (logged and counted); the
// Resolve calls of a dropped batch still run, its events are not published.
type writer struct {
	in      chan record
	done    chan struct{} // closed when run returns
	repo    *Repo
	s       *store.Store
	pub     events.Publisher
	metrics *metrics.Metrics // nil in tests
	log     *slog.Logger
	// onChange is called after a commit that opened or closed an incident or paused or resumed a monitor
	onChange atomic.Pointer[func()]

	// owned by the run goroutine
	batch    []record
	attempts int // failed attempts of the records in batch
}

func newWriter(s *store.Store, repo *Repo, pub events.Publisher, met *metrics.Metrics, log *slog.Logger) *writer {
	if pub == nil {
		pub = events.Nop{}
	}
	return &writer{in: make(chan record, writerQueue), done: make(chan struct{}), repo: repo, s: s, pub: pub, metrics: met, log: log}
}

// run stores the queued records every 2 s or at 100 records. When ctx ends it stores the records still queued
// within 5 s (one attempt) and returns; records queued later are dropped.
func (w *writer) run(ctx context.Context) {
	defer close(w.done)
	t := time.NewTicker(writerInterval)
	defer t.Stop()
	bg := context.WithoutCancel(ctx)
	for {
		select {
		case r := <-w.in:
			w.batch = append(w.batch, r)
			if len(w.batch) >= writerBatch && w.attempts == 0 { // while failing, only the tick retries
				w.flush(bg, writerTimeout, false)
			}
		case <-t.C:
			w.flush(bg, writerTimeout, false)
		case <-ctx.Done():
			final, cancel := context.WithTimeout(bg, writerFinal)
			defer cancel()
			for {
				select {
				case r := <-w.in:
					w.batch = append(w.batch, r)
					if len(w.batch) >= writerBatch {
						w.flush(final, writerFinal, true)
					}
					continue
				default:
				}
				break
			}
			w.flush(final, writerFinal, true)
			return
		}
	}
}

// flush stores w.batch. On failure the batch is kept for the next flush; after writerAttempts failures, or at once
// when final, it is dropped. The Resolve calls of a dropped batch still run: the in-memory state has changed, so a
// kept dedup key would suppress the next event of the same monitor.
func (w *writer) flush(parent context.Context, timeout time.Duration, final bool) {
	if len(w.batch) == 0 {
		return
	}
	sctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	err := w.store(sctx, w.batch)
	if err == nil {
		w.batch, w.attempts = nil, 0
		return
	}
	w.attempts++
	if !final && w.attempts < writerAttempts {
		w.log.Warn("storing uptime results failed, trying again", "records", len(w.batch), "attempt", w.attempts, "error", err)
		return
	}
	w.log.Error("storing uptime results failed, records dropped", "records", len(w.batch), "attempts", w.attempts, "error", err)
	if w.metrics != nil {
		w.metrics.UptimeRecordsDropped(len(w.batch))
	}
	for _, r := range w.batch {
		for _, k := range r.Resolve {
			w.pub.Resolve(k[0], k[1])
		}
	}
	w.batch, w.attempts = nil, 0
}

// enqueue queues r; it blocks while the queue is full (back-pressure) and drops r only after run returned.
func (w *writer) enqueue(r record) {
	select {
	case w.in <- r:
	case <-w.done:
	}
}

type hourKey struct {
	id   string
	hour int64
}

// store writes recs in one transaction in their order. A record whose monitor no longer exists (SaveState
// updates no row) is skipped entirely. Resolve and Publish run after the commit.
func (w *writer) store(ctx context.Context, recs []record) error {
	if len(recs) == 0 {
		return nil
	}
	tx, err := w.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit

	var (
		results []Result
		deltas  []HourlyDelta
		index   = map[hourKey]int{}
		kept    []record
	)
	for _, r := range recs {
		if err := w.repo.SaveState(ctx, tx, r.Monitor); errors.Is(err, hosts.ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		if res := r.Result; res != nil {
			results = append(results, *res)
			hour := res.Time.UTC().Truncate(time.Hour)
			k := hourKey{res.MonitorID, hour.UnixMilli()}
			i, ok := index[k]
			if !ok {
				i = len(deltas)
				index[k] = i
				deltas = append(deltas, HourlyDelta{MonitorID: res.MonitorID, Hour: hour})
			}
			d := &deltas[i]
			d.Checks++
			if !res.OK {
				d.Failed++
			}
			if res.State == StateDown {
				d.Down++
			}
			if res.MS >= 0 {
				d.MSSum += res.MS
				d.MSCount++
				d.MSMax = max(d.MSMax, res.MS)
			}
		}
		if r.Open != nil {
			if err := w.repo.OpenIncident(ctx, tx, r.Open); err != nil {
				return err
			}
		}
		// An incident row can be missing when an earlier batch failed; the close or mark is then skipped.
		if r.CloseID != "" {
			if err := w.repo.CloseIncident(ctx, tx, r.CloseID, r.Monitor.StateSince); err != nil && !errors.Is(err, hosts.ErrNotFound) {
				return err
			}
		}
		if r.NotifyID != "" {
			if err := w.repo.MarkNotified(ctx, tx, r.NotifyID); err != nil && !errors.Is(err, hosts.ErrNotFound) {
				return err
			}
		}
		kept = append(kept, r)
	}
	if err := w.repo.InsertResults(ctx, tx, results); err != nil {
		return err
	}
	if err := w.repo.UpsertHourly(ctx, tx, deltas); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	changed := false
	for _, r := range kept {
		changed = changed || r.Open != nil || r.CloseID != "" || r.Paused
	}
	if fn := w.onChange.Load(); changed && fn != nil {
		(*fn)()
	}
	for _, r := range kept {
		for _, k := range r.Resolve {
			w.pub.Resolve(k[0], k[1])
		}
		for _, e := range r.Publish {
			w.pub.Publish(e)
		}
	}
	return nil
}
