package histimport

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	sessionTTL  = time.Hour
	day         = 24 * time.Hour
	wallLayout  = "2006-01-02T15:04:05" // the collector's timestamp text up to the second, without fraction and offset
	wipeTimeout = 10 * time.Second      // wiping the unfinished day when a job stops
	// A UTC day's documents have a wall-clock time between 12 h before and 14 h after the day (UTC offsets −12:00 to
	// +14:00), so a day is read as the wall-clock hours [day − 12 h, day + 38 h): 50 one-hour windows.
	wallBefore    = 12 * time.Hour
	wallAfter     = 38 * time.Hour
	windowsPerDay = int((wallAfter + wallBefore) / time.Hour)
	kvNativeStart = "import:accesslog:native_start"
	kvOpenDay     = "import:accesslog:open_day"
	kvPrefix      = "import:accesslog:"
	kvDoneSuffix  = ":done_until"
	defaultLimit  = 10000
	saltBytes     = 32
)

// Job states.
const (
	StateRunning   = "running"
	StateDone      = "done"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
)

var (
	// ErrRunning: an import job is running.
	ErrRunning = errors.New("an access log import is running")
	// ErrNoSession: there is no session with this ID (none opened, expired or discarded).
	ErrNoSession = errors.New("no access log import session")
	// ErrStopped: npme is stopping, no job starts.
	ErrStopped = errors.New("the access log import is stopped")
)

// Actor is who started a job (audit).
type Actor struct {
	Principal authz.Principal
	IP        string
}

// HostView is a collector host with the npme host it most likely belongs to ("" = none found).
type HostView struct {
	SourceHost
	SuggestedHostID string
}

// Session is an opened collector. From is the earliest first_seen day (not before a day another source imported),
// To is NativeStart: requests from NativeStart on are counted by npme already. DoneUntil is the end of the last
// imported day of this collector (RFC 3339, "" = none). Notes explain limits of the range.
type Session struct {
	ID, Source            string // Source: scheme://host:port
	Hosts                 []HostView
	NativeStart, From, To time.Time
	DoneUntil             string
	Notes                 []string
	ExpiresAt             time.Time
}

// RunInput starts a job. Mappings: collector host (http_host, else server_name) → npme host ID; "" or a missing
// host = not imported. From and To are cut to whole UTC days (zero = the session's range; From = To is that one
// day); To is capped at the native start.
type RunInput struct {
	SessionID string
	Mappings  map[string]string
	From, To  time.Time
}

// Job is the state of the last job. Queued counts rows handed to the analytics writer (a failed write batch drops
// them, counted in npme_ingest_dropped_total); Skipped counts documents that were not stored (privacy level off,
// dropped bots, unreadable documents), Unmapped documents of hosts without a mapping. AlreadyImported counts the
// windows of days imported before.
type Job struct {
	State                                      string
	WindowsDone, WindowsTotal                  int
	Queued, Skipped, Unmapped, AlreadyImported int64
	DaysClosed                                 int
	Error                                      string
	StartedAt, FinishedAt                      time.Time
}

// Options are the dependencies. Audit and Log may be nil; Limit 0 = 10 000 (the collector's default page size); Client nil = no environment proxies.
type Options struct {
	Deps   *analytics.HistoryDeps
	Hosts  func(ctx context.Context) (hosts.State, error)
	Audit  *audit.Logger
	Now    func() time.Time
	Log    *slog.Logger
	Limit  int
	Client *http.Client
}

// Service holds one session and runs one job at a time on the Run goroutine.
type Service struct {
	o     Options
	now   func() time.Time
	log   *slog.Logger
	limit int

	openMu sync.Mutex // serializes Open (native start is written once)
	starts chan jobReq

	mu        sync.Mutex
	sess      *Session
	client    *Client // of sess
	job       *Job    // the last job
	running   bool
	cancel    context.CancelFunc // of the running job; nil before Run picked it up
	cancelled bool               // Cancel was called for the running job
	stopped   bool               // Run returned
}

type jobReq struct {
	actor    Actor
	sess     Session
	client   *Client
	mappings map[string]string
	from, to time.Time
}

func New(o Options) *Service {
	s := &Service{o: o, now: o.Now, log: o.Log, limit: o.Limit, starts: make(chan jobReq, 1)}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.limit <= 0 {
		s.limit = defaultLimit
	}
	return s
}

// Open reads the collector's hosts and replaces the session. The first Open writes the native start (never changed).
func (s *Service) Open(ctx context.Context, rawURL string) (Session, error) {
	s.openMu.Lock()
	defer s.openMu.Unlock()
	if s.isRunning() {
		return Session{}, ErrRunning
	}
	c, err := NewClient(rawURL, s.o.Client)
	if err != nil {
		return Session{}, err
	}
	src, err := c.Hosts(ctx)
	if err != nil {
		return Session{}, err
	}
	native, err := s.nativeStart(ctx)
	if err != nil {
		return Session{}, err
	}
	own, others, err := s.doneUntil(ctx, c.Key())
	if err != nil {
		return Session{}, err
	}
	state, err := s.o.Hosts(ctx)
	if err != nil {
		return Session{}, fmt.Errorf("read hosts: %w", err)
	}
	id, err := uuid.NewV7()
	if err != nil {
		return Session{}, err
	}
	sess := Session{ID: id.String(), Source: c.Source(), Hosts: make([]HostView, 0, len(src)), NativeStart: native,
		From: native, To: native, ExpiresAt: s.now().Add(sessionTTL)}
	if !own.IsZero() {
		sess.DoneUntil = own.Format(time.RFC3339)
	}
	for _, h := range src {
		sess.Hosts = append(sess.Hosts, HostView{SourceHost: h, SuggestedHostID: suggest(state, h)})
		if t, err := time.Parse(time.RFC3339Nano, h.FirstSeen); err == nil {
			sess.From = minTime(sess.From, t.UTC().Truncate(day))
		}
	}
	if sess.From.Before(others) {
		sess.From = minTime(others, native)
		sess.Notes = append(sess.Notes, fmt.Sprintf("Days before %s were imported from another accesslog-collector address; "+
			"they are not imported again.", others.Format(time.DateOnly)))
	}
	s.mu.Lock()
	s.sess, s.client = &sess, c
	s.mu.Unlock()
	return copySession(sess), nil
}

// Start checks the input and starts a job; it runs on the Run goroutine (whose ctx it follows).
func (s *Service) Start(ctx context.Context, a Actor, in RunInput) (Job, error) {
	s.mu.Lock()
	running, stopped := s.running, s.stopped
	sess, c := s.sess, s.client
	s.mu.Unlock()
	switch {
	case stopped:
		return Job{}, ErrStopped
	case running:
		return Job{}, ErrRunning
	case sess == nil || in.SessionID == "" || sess.ID != in.SessionID || !s.now().Before(sess.ExpiresAt):
		return Job{}, ErrNoSession
	}
	state, err := s.o.Hosts(ctx)
	if err != nil {
		return Job{}, fmt.Errorf("read hosts: %w", err)
	}
	mappings := make(map[string]string, len(in.Mappings))
	for src, id := range in.Mappings {
		if id == "" {
			continue
		}
		i := slices.IndexFunc(state.Hosts, func(h hosts.Host) bool { return h.ID == id })
		if i < 0 || state.Hosts[i].Kind == hosts.KindStream {
			return Job{}, &hosts.ValidationError{Field: "mappings", Reason: fmt.Sprintf("%q is not the ID of an HTTP host", id)}
		}
		mappings[src] = id
	}
	if len(mappings) == 0 {
		return Job{}, &hosts.ValidationError{Field: "mappings", Reason: "map at least one collector host to an npme host"}
	}
	from, to := in.From, in.To
	if from.IsZero() {
		from = sess.From
	}
	if to.IsZero() {
		to = sess.To
	}
	from = from.UTC().Truncate(day)
	if t := to.UTC().Truncate(day); t.Before(to) {
		to = t.Add(day)
	}
	if to.Equal(from) { // from = to: that one day (Ruling B-I1)
		to = from.Add(day)
	}
	to = minTime(to.UTC(), sess.NativeStart)
	if !from.Before(to) {
		return Job{}, &hosts.ValidationError{Field: "from", Reason: "must be before to and before the native start " +
			sess.NativeStart.Format(time.DateOnly)}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return Job{}, ErrStopped
	}
	if s.running {
		return Job{}, ErrRunning
	}
	s.running, s.cancel, s.cancelled = true, nil, false
	s.job = &Job{State: StateRunning, WindowsTotal: int(to.Sub(from)/day) * windowsPerDay, StartedAt: s.now()}
	s.starts <- jobReq{actor: a, sess: copySession(*sess), client: c, mappings: mappings, from: from, to: to}
	return *s.job, nil
}

// Status returns the session (nil when there is none or it expired) and the last job (nil before the first).
func (s *Service) Status() (*Session, *Job) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var sess *Session
	if s.sess != nil && s.now().Before(s.sess.ExpiresAt) {
		c := copySession(*s.sess)
		sess = &c
	}
	var job *Job
	if s.job != nil {
		j := *s.job
		job = &j
	}
	return sess, job
}

// Cancel stops the running job after its current window and drops the session. A later job resumes.
func (s *Service) Cancel() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sess, s.client = nil, nil
	if s.running {
		s.cancelled = true
		if s.cancel != nil {
			s.cancel()
		}
	}
}

// Run runs the jobs until ctx ends; it returns after the running job stopped (its unfinished day wiped).
func (s *Service) Run(ctx context.Context) {
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stopped = true
		select {
		case <-s.starts: // started but never picked up
			s.finish(StateCancelled, "")
		default:
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-s.starts:
			s.runJob(ctx, r)
		}
	}
}

func (s *Service) isRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// finish ends the job record; s.mu is held.
func (s *Service) finish(state, msg string) {
	s.running, s.cancel, s.cancelled = false, nil, false
	s.job.State, s.job.Error, s.job.FinishedAt = state, msg, s.now()
}

// progress changes the job record under the lock.
func (s *Service) progress(fn func(j *Job)) {
	s.mu.Lock()
	fn(s.job)
	s.mu.Unlock()
}

func (s *Service) runJob(ctx context.Context, r jobReq) {
	jctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	s.cancel = cancel
	if s.cancelled {
		cancel()
	}
	s.mu.Unlock()

	err := func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("accesslog import panicked", "panic", p, "stack", string(debug.Stack()))
				err = errors.New("internal error")
			}
		}()
		return s.importRange(jctx, r)
	}()

	state, msg := StateDone, ""
	switch {
	case err == nil:
	case jctx.Err() != nil:
		state = StateCancelled
	default:
		state, msg = StateFailed, err.Error()
	}
	s.mu.Lock()
	s.finish(state, msg)
	job := *s.job
	s.mu.Unlock()

	s.log.Info("accesslog import finished", "source", r.sess.Source, "state", state, "queued", job.Queued,
		"skipped", job.Skipped, "unmapped", job.Unmapped, "days_closed", job.DaysClosed, "error", msg)
	if s.o.Audit != nil {
		details := map[string]any{"source": r.sess.Source, "from": r.from.Format(time.DateOnly), "to": r.to.Format(time.DateOnly),
			"queued": job.Queued, "skipped": job.Skipped, "unmapped": job.Unmapped, "state": state}
		if aerr := s.o.Audit.Record(context.WithoutCancel(ctx), r.actor.Principal, r.actor.IP, "accesslog_import.completed",
			"accesslog_import", r.sess.ID, details); aerr != nil {
			s.log.Error("writing audit entry failed", "action", "accesslog_import.completed", "error", aerr)
		}
	}
}

// importRange imports the UTC days [r.from, r.to) one after another (controller ruling: day-granular). Days before
// the done marker of any collector count as already imported. The day being imported is stored in an_kv
// (import:accesslog:open_day, one per instance) before its first row is queued and cleared after its done marker; a
// job wipes a stored open day first, whatever its range: a crash may have left a part of it. A day's marker
// (done_until = its end) is written only after it was closed.
func (s *Service) importRange(ctx context.Context, r jobReq) error {
	d := s.o.Deps
	key := kvPrefix + r.client.Key() + kvDoneSuffix
	own, others, err := s.doneUntil(ctx, r.client.Key())
	if err != nil {
		return err
	}
	floor := maxTime(own, others)
	if err := s.wipeOpenDay(ctx, floor); err != nil {
		return err
	}
	start := r.from
	if floor.After(start) {
		start = minTime(floor, r.to)
	}
	if n := int(start.Sub(r.from) / day); n > 0 {
		s.progress(func(j *Job) {
			j.WindowsDone += n * windowsPerDay
			j.AlreadyImported += int64(n * windowsPerDay)
		})
	}
	if !start.Before(r.to) {
		return nil
	}

	// The retention hold covers only the open day (Ruling B-I2): it is taken before the day's first row is queued and
	// released after its close and done marker, or after the unfinished day was wiped. A closed day needs its raw
	// rows no longer (they are rolled up), so the normal raw retention applies to it during the job too.
	var release func() // the hold of the open day; nil between days
	var open time.Time // the day whose rows may be queued but not closed
	defer func() {
		if !open.IsZero() {
			wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), wipeTimeout)
			if err := s.wipe(wctx, open); err != nil {
				s.log.Error("accesslog import: wipe the unfinished day (the next import wipes it again)",
					"day", open.Format(time.DateOnly), "error", err)
			} else if err := d.SetKV(wctx, kvOpenDay, ""); err != nil {
				s.log.Error("accesslog import: clear the open day", "error", err)
			}
			cancel()
		}
		if release != nil {
			release()
		}
	}()

	open = start
	if err := s.wipe(ctx, start); err != nil {
		return err
	}
	for dd := start; dd.Before(r.to); dd = dd.Add(day) {
		open = dd
		if err := d.SetKV(ctx, kvOpenDay, dd.Format(time.RFC3339)); err != nil {
			return err
		}
		release = d.Jobs.HoldRetention(dd.UnixMilli(), dd.Add(day).UnixMilli())
		n, err := s.importDay(ctx, r, dd)
		if err != nil {
			return err
		}
		if n > 0 {
			if err := s.closeDay(ctx, dd); err != nil {
				return fmt.Errorf("close day %s: %w", dd.Format(time.DateOnly), err)
			}
		}
		if err := d.SetKV(ctx, key, dd.Add(day).Format(time.RFC3339)); err != nil {
			return err
		}
		open = time.Time{}
		release()
		release = nil
		if err := d.SetKV(ctx, kvOpenDay, ""); err != nil {
			return err
		}
		if n > 0 {
			s.progress(func(j *Job) { j.DaysClosed++ })
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// wipeOpenDay wipes the day a job left open (import:accesslog:open_day) and clears the key. A stored day before
// floor (the latest done marker) was closed: only its key is left from a stop between the two writes.
func (s *Service) wipeOpenDay(ctx context.Context, floor time.Time) error {
	d := s.o.Deps
	v, ok, err := d.KV(ctx, kvOpenDay)
	if err != nil || !ok || v == "" {
		return err
	}
	open, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return fmt.Errorf("%s: %w", kvOpenDay, err)
	}
	if !open.Before(floor) {
		if err := s.wipe(ctx, open.UTC()); err != nil {
			return err
		}
	}
	return d.SetKV(ctx, kvOpenDay, "")
}

// importDay queues the rows of the UTC day dd and returns how many it queued.
func (s *Service) importDay(ctx context.Context, r jobReq, dd time.Time) (int64, error) {
	d := s.o.Deps
	salt := make([]byte, saltBytes) // in memory for this day only: daily visitors work, no salt outlives the job
	if _, err := rand.Read(salt); err != nil {
		return 0, err
	}
	in := analytics.HistoryInput{Snap: d.Snapshot(), Settings: d.Settings(), Salt: salt, Geo: d.Geo}
	if d.Own != nil {
		in.Own = d.Own() // the same traffic classes as live rows (analytics.Classify)
	}
	date := dd.Format(time.DateOnly)
	end := dd.Add(day)
	seen := map[string]struct{}{}
	var total int64
	for w := dd.Add(-wallBefore); w.Before(dd.Add(wallAfter)); w = w.Add(time.Hour) {
		err := s.fetch(ctx, r.client, w, w.Add(time.Hour), func(docs []analytics.CollectorDoc) error {
			var queued, skipped, unmapped int64
			defer func() {
				total += queued
				s.progress(func(j *Job) { j.Queued += queued; j.Skipped += skipped; j.Unmapped += unmapped })
			}()
			for _, doc := range docs {
				text := doc.Text("timestamp")
				t, err := time.Parse(time.RFC3339Nano, text)
				if err != nil {
					if strings.HasPrefix(text, date) { // counted once: on the day of its wall-clock date
						skipped++
					}
					continue
				}
				if t.Before(dd) || !t.Before(end) {
					continue // another day's document
				}
				if id := doc.Text("request_id"); id != "" {
					if _, dup := seen[id]; dup {
						continue
					}
					seen[id] = struct{}{}
				}
				host := doc.Text("http_host")
				if host == "" {
					host = doc.Text("server_name")
				}
				in.HostID = r.mappings[host]
				if in.HostID == "" {
					unmapped++
					continue
				}
				row, _, ok, err := analytics.HistoryRow(doc, in)
				if err != nil || !ok {
					skipped++
					continue
				}
				if err := d.Writer.EnqueueWait(ctx, row); err != nil {
					return err
				}
				queued++
			}
			return nil
		})
		if err != nil {
			return total, err
		}
		s.progress(func(j *Job) { j.WindowsDone++ })
	}
	return total, nil
}

// windowKeys returns startDate and endDate of the wall-clock window [a, b) of whole seconds (Ruling 23 in seconds):
// startDate = a without fraction, which sorts before every text of second a ("…:05.123+01:00", "…:05+01:00",
// "…:05Z"); endDate = the last second of the window followed by "~", which sorts after every text of that second.
// So a timestamp with or without milliseconds falls into exactly one window.
func windowKeys(a, b time.Time) (start, end string) {
	return a.Format(wallLayout), b.Add(-time.Second).Format(wallLayout) + "~"
}

// fetch reads the wall-clock window [a, b) (whole seconds, see windowKeys). A full answer is split in halves at whole
// seconds down to one second.
func (s *Service) fetch(ctx context.Context, c *Client, a, b time.Time, fn func([]analytics.CollectorDoc) error) error {
	start, end := windowKeys(a, b)
	docs, err := c.Logs(ctx, start, end, s.limit)
	if err != nil {
		return err
	}
	if len(docs) >= s.limit {
		if b.Sub(a) <= time.Second {
			return fmt.Errorf("more than %d requests in one second (%s)", s.limit, a.Format(wallLayout))
		}
		mid := a.Add(b.Sub(a) / 2).Truncate(time.Second) // a and b are whole seconds at least 2 s apart
		if err := s.fetch(ctx, c, a, mid, fn); err != nil {
			return err
		}
		return s.fetch(ctx, c, mid, b, fn)
	}
	return fn(docs)
}

// closeDay stores the queued rows, rolls them up and computes the day's visitors and top lists.
func (s *Service) closeDay(ctx context.Context, dd time.Time) error {
	j := s.o.Deps.Jobs
	if err := j.LockContext(ctx); err != nil {
		return err
	}
	defer j.Unlock()
	if err := s.o.Deps.Writer.Exec(ctx, func(context.Context, *sql.Tx) error { return nil }); err != nil {
		return err
	}
	if err := j.Rollup(ctx); err != nil {
		return err
	}
	return j.CloseDay(ctx, dd)
}

// wipe deletes everything of the UTC day dd (queued rows are stored first, then rolled up and deleted).
func (s *Service) wipe(ctx context.Context, dd time.Time) error {
	j := s.o.Deps.Jobs
	if err := j.LockContext(ctx); err != nil { // the exit wipe passes a 10 s ctx: it never waits longer
		return fmt.Errorf("wipe day %s: %w", dd.Format(time.DateOnly), err)
	}
	defer j.Unlock()
	if err := j.WipeDay(ctx, dd); err != nil {
		return fmt.Errorf("wipe day %s: %w", dd.Format(time.DateOnly), err)
	}
	return nil
}

// nativeStart returns import:accesslog:native_start, writing it at the first call: the start of the first UTC day with
// npme analytics data (day rollups or raw rows), else today.
func (s *Service) nativeStart(ctx context.Context) (time.Time, error) {
	d := s.o.Deps
	if v, ok, err := d.KV(ctx, kvNativeStart); err != nil {
		return time.Time{}, err
	} else if ok {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return time.Time{}, fmt.Errorf("%s: %w", kvNativeStart, err)
		}
		return t.UTC(), nil
	}
	// Raw rows count too: the minute rollup may not have seen the first live rows yet.
	t := s.now().UTC().Truncate(day)
	for _, q := range []string{"SELECT MIN(bucket) FROM an_rollup_day", "SELECT MIN(ts) FROM an_requests"} {
		var first sql.NullInt64
		if err := d.Reader.QueryRowContext(ctx, q).Scan(&first); err != nil {
			return time.Time{}, fmt.Errorf("read the first analytics day: %w", err)
		}
		if first.Valid {
			t = minTime(t, time.UnixMilli(first.Int64).UTC().Truncate(day))
		}
	}
	if err := d.SetKV(ctx, kvNativeStart, t.Format(time.RFC3339)); err != nil {
		return time.Time{}, err
	}
	return t, nil
}

// doneUntil returns the done marker of the collector with key and the latest one of all other collectors (zero =
// none): one history range per instance.
func (s *Service) doneUntil(ctx context.Context, key string) (own, others time.Time, err error) {
	rows, err := s.o.Deps.Reader.QueryContext(ctx, "SELECT key, value FROM an_kv WHERE key LIKE 'import:accesslog:%'")
	if err != nil {
		return own, others, fmt.Errorf("read import markers: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return own, others, err
		}
		if !strings.HasSuffix(k, kvDoneSuffix) {
			continue
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return own, others, fmt.Errorf("%s: %w", k, err)
		}
		if k == kvPrefix+key+kvDoneSuffix {
			own = t.UTC()
		} else {
			others = maxTime(others, t.UTC())
		}
	}
	return own, others, rows.Err()
}

// suggest returns the ID of the first non-stream host with the collector host as a domain, else the first one whose
// wildcard domain matches it.
func suggest(st hosts.State, h SourceHost) string {
	name := strings.ToLower(h.Host)
	if name == "" {
		name = strings.ToLower(h.ServerName)
	}
	if i := strings.LastIndexByte(name, ':'); i >= 0 && !strings.Contains(name[i:], "]") {
		name = name[:i]
	}
	if name == "" {
		return ""
	}
	wildcard := ""
	for _, host := range st.Hosts {
		if host.Kind == hosts.KindStream {
			continue
		}
		for _, d := range host.Domains {
			d = strings.ToLower(d)
			switch {
			case d == name:
				return host.ID
			case wildcard == "" && strings.HasPrefix(d, "*.") && strings.HasSuffix(name, d[1:]) && len(name) > len(d)-1:
				wildcard = host.ID
			}
		}
	}
	return wildcard
}

func copySession(s Session) Session {
	s.Hosts = slices.Clone(s.Hosts)
	s.Notes = slices.Clone(s.Notes)
	return s
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
