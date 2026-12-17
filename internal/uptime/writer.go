package uptime

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	writerQueue    = 1024
	writerBatch    = 100
	writerInterval = 2 * time.Second
	writerTimeout  = 30 * time.Second // one batch
	writerFinal    = 5 * time.Second  // the rest at shutdown
)

// record is everything one check (or one pause, resume or late notification) changes.
type record struct {
	Monitor  Monitor   // snapshot with the new state columns
	Result   *Result   // nil: only the monitor row changes
	Open     *Incident // wentDown
	CloseID  string    // wentUp or paused; closed at Monitor.StateSince
	NotifyID string    // flap guard expired for an open incident
	Publish  []events.Event
	Resolve  [][2]string // (type, key) pairs, called before Publish
}

// writer stores the records of the scheduler in batches (Ruling 16). It is the only writer of monitor state,
// results, hourly rows and incidents; events are published after the commit.
type writer struct {
	in   chan record
	done chan struct{} // closed when run returns
	repo *Repo
	s    *store.Store
	pub  events.Publisher
	log  *slog.Logger
}

func newWriter(s *store.Store, repo *Repo, pub events.Publisher, log *slog.Logger) *writer {
	if pub == nil {
		pub = events.Nop{}
	}
	return &writer{in: make(chan record, writerQueue), done: make(chan struct{}), repo: repo, s: s, pub: pub, log: log}
}

// run stores the queued records every 2 s or at 100 records. When ctx ends it stores the records still queued
// within 5 s and returns; records queued later are dropped.
func (w *writer) run(ctx context.Context) {
	defer close(w.done)
	t := time.NewTicker(writerInterval)
	defer t.Stop()
	var batch []record
	flush := func(parent context.Context, timeout time.Duration) {
		if len(batch) == 0 {
			return
		}
		sctx, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		if err := w.store(sctx, batch); err != nil {
			w.log.Error("storing uptime results failed", "records", len(batch), "error", err)
		}
		batch = nil
	}
	for {
		select {
		case r := <-w.in:
			batch = append(batch, r)
			if len(batch) >= writerBatch {
				flush(context.WithoutCancel(ctx), writerTimeout)
			}
		case <-t.C:
			flush(context.WithoutCancel(ctx), writerTimeout)
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.WithoutCancel(ctx), writerFinal)
			defer cancel()
			for {
				select {
				case r := <-w.in:
					batch = append(batch, r)
					if len(batch) >= writerBatch {
						flush(final, writerFinal)
					}
					continue
				default:
				}
				break
			}
			flush(final, writerFinal)
			return
		}
	}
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
