package notify

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func berlin(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func TestQuietUntil(t *testing.T) {
	loc := berlin(t)
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, loc) }
	cases := []struct {
		name, start, end string
		t                time.Time
		quiet            bool
		until            time.Time
	}{
		{"before window", "22:00", "07:00", at(15, 21, 59), false, time.Time{}},
		{"window start", "22:00", "07:00", at(15, 22, 0), true, at(16, 7, 0)},
		{"after midnight", "22:00", "07:00", at(16, 6, 59), true, at(16, 7, 0)},
		{"window end", "22:00", "07:00", at(16, 7, 0), false, time.Time{}},
		{"same-day window", "08:00", "12:00", at(15, 9, 0), true, at(15, 12, 0)},
		{"DST day", "01:00", "04:00", time.Date(2026, 3, 29, 1, 30, 0, 0, loc), true, time.Date(2026, 3, 29, 4, 0, 0, 0, loc)},
	}
	for _, c := range cases {
		until, quiet := quietUntil(c.start, c.end, c.t.UTC(), loc)
		if quiet != c.quiet || (quiet && !until.Equal(c.until)) {
			t.Errorf("%s: got %v %v, want %v %v", c.name, until, quiet, c.until, c.quiet)
		}
	}
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

type fakeHostLister []hosts.Host

func (f fakeHostLister) ListHosts(context.Context) ([]hosts.Host, error) { return f, nil }

type fakeCertLister []certs.Certificate

func (f fakeCertLister) ListCertificates(context.Context) ([]certs.Certificate, error) { return f, nil }

type sendRecorder struct {
	mu    sync.Mutex
	calls []Message
	err   error
}

func (r *sendRecorder) send(_ context.Context, _ Channel, m Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, m)
	return r.err
}

func (r *sendRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *sendRecorder) setErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

var dispatchActor = proxy.Actor{Principal: authz.SessionPrincipal("u1", "admin"), IP: "192.0.2.1"}

func TestDispatch(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		loc := berlin(t)
		box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
		clk := &testClock{t: t0}
		rec := &sendRecorder{}
		svc := New(Options{
			Store: s, Box: box, Audit: audit.NewLogger(s, clk.now), Location: loc, Version: "1.0.0", Now: clk.now,
			Hosts: fakeHostLister{{ID: "h1", Name: "One", Kind: hosts.KindProxy}, {ID: "h2", Name: "Two", Kind: hosts.KindProxy}},
			Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		svc.send = rec.send

		webhook := func(name string, enabled bool) Channel {
			c, err := svc.CreateChannel(ctx, dispatchActor, Channel{Name: name, Type: "webhook", Enabled: enabled,
				Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": "https://hooks.example.test/" + name}}, false)
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		chA, chB := webhook("a", true), webhook("b", false)
		rule := func(r Rule) Rule {
			r.Enabled = true
			out, err := svc.CreateRule(ctx, dispatchActor, r, false)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		r1 := rule(Rule{Name: "r1", EventTypes: []string{events.CertOrderFailed}, ChannelIDs: []string{chA.ID, chB.ID}, RepeatMinutes: 60})
		rule(Rule{Name: "r2", EventTypes: []string{"*"}, HostIDs: []string{"h1"}, ChannelIDs: []string{chA.ID}})

		// publish enqueues; handle stores the event and its deliveries. It returns the stored event.
		publish := func(e events.Event) EventRecord {
			t.Helper()
			svc.Publish(e)
			if err := svc.handle(ctx, <-svc.queue); err != nil {
				t.Fatal(err)
			}
			list, err := svc.ListEvents(ctx, 1, nil, "")
			if err != nil || len(list) != 1 {
				t.Fatalf("events: %v %v", list, err)
			}
			return list[0]
		}
		deliver := func() {
			t.Helper()
			if err := svc.deliverDue(ctx); err != nil {
				t.Fatal(err)
			}
		}
		// delivery returns the only delivery of the event (reloaded).
		delivery := func(id string) Delivery {
			t.Helper()
			list, err := svc.ListEvents(ctx, 100, nil, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range list {
				if e.ID == id {
					if len(e.Deliveries) != 1 {
						t.Fatalf("event %s: %d deliveries, want 1: %+v", e.Type, len(e.Deliveries), e.Deliveries)
					}
					return e.Deliveries[0]
				}
			}
			t.Fatalf("event %s not found", id)
			return Delivery{}
		}
		certFailed := events.Event{Type: events.CertOrderFailed, Key: "c1", Title: "Order failed: Shop", Message: "validation failed", HostIDs: []string{"h2"}}

		// First event: one delivery (R1 → A; B is disabled, R2 filters on h1), sent by the worker.
		ev := publish(certFailed)
		if d := delivery(ev.ID); d.RuleID != r1.ID || d.ChannelID != chA.ID || d.Status != "pending" {
			t.Fatalf("first delivery: %+v", d)
		}
		deliver()
		if rec.count() != 1 || rec.calls[0].Title != "Order failed: Shop" {
			t.Fatalf("sends: %+v", rec.calls)
		}
		if d := delivery(ev.ID); d.Status != "sent" || d.Attempts != 1 {
			t.Fatalf("after send: %+v", d)
		}
		if c, _, err := svc.GetChannel(ctx, chA.ID); err != nil || c.LastSuccessAt.IsZero() {
			t.Fatalf("channel A: %+v %v", c, err)
		}

		// Deduplication, repeat and resolve.
		clk.set(t0.Add(10 * time.Minute))
		ev = publish(certFailed)
		if d := delivery(ev.ID); d.Status != "suppressed" || d.Reason != "duplicate" {
			t.Fatalf("duplicate: %+v", d)
		}
		deliver()
		if rec.count() != 1 {
			t.Fatalf("duplicate was sent")
		}
		clk.set(t0.Add(61 * time.Minute))
		if d := delivery(publish(certFailed).ID); d.Status != "pending" {
			t.Fatalf("after repeat interval: %+v", d)
		}
		deliver()
		svc.Resolve(events.CertOrderFailed, "c1")
		if err := svc.handle(ctx, <-svc.queue); err != nil {
			t.Fatal(err)
		}
		clk.set(t0.Add(62 * time.Minute))
		if d := delivery(publish(certFailed).ID); d.Status != "pending" {
			t.Fatalf("after resolve: %+v", d)
		}
		deliver()

		// Host filter and type filter: nothing matches.
		ev = publish(events.Event{Type: events.LoginNewIP, Key: "u1:192.0.2.9", Title: "New login"})
		if len(ev.Deliveries) != 0 {
			t.Fatalf("login event matched: %+v", ev.Deliveries)
		}

		// Quiet hours: 23:00 Berlin. A warning waits until 07:00, a critical event goes out at once.
		rule(Rule{Name: "r3", EventTypes: []string{"*"}, ChannelIDs: []string{chA.ID}, QuietStart: "22:00", QuietEnd: "07:00"})
		clk.set(time.Date(2026, 12, 15, 23, 0, 0, 0, loc))
		held := publish(events.Event{Type: events.CertExpiring, Key: "x1", Title: "Expires soon"})
		if d := delivery(held.ID); d.Status != "pending" || d.Reason != "quiet_hours" || !d.NextAttemptAt.Equal(time.Date(2026, 12, 16, 7, 0, 0, 0, loc)) {
			t.Fatalf("quiet delivery: %+v", d)
		}
		crit := publish(events.Event{Type: events.NginxReloadFailed, Key: "nginx", Title: "nginx failed"})
		clk.set(time.Date(2026, 12, 15, 23, 30, 0, 0, loc))
		before := rec.count()
		deliver()
		if rec.count() != before+1 || rec.calls[before].Title != "nginx failed" {
			t.Fatalf("quiet pass sent %d messages", rec.count()-before)
		}
		if d := delivery(held.ID); d.Status != "pending" {
			t.Fatalf("held delivery: %+v", d)
		}
		if d := delivery(crit.ID); d.Status != "sent" {
			t.Fatalf("critical delivery: %+v", d)
		}

		// Temporary errors: 4 attempts (now, +1, +5, +30 min), then failed.
		rec.setErr(&SendError{Text: "HTTP 503"})
		tmp := publish(events.Event{Type: events.NginxReloadFailed, Key: "t1", Title: "temp"})
		now := clk.now()
		deliver()
		d := delivery(tmp.ID)
		if d.Status != "pending" || d.Attempts != 1 || !d.NextAttemptAt.Equal(now.Add(time.Minute)) || d.LastError != "HTTP 503" {
			t.Fatalf("first failure: %+v", d)
		}
		for _, wait := range []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute} {
			now = now.Add(wait)
			clk.set(now)
			deliver()
		}
		if d := delivery(tmp.ID); d.Status != "failed" || d.Attempts != 4 {
			t.Fatalf("after 4 failures: %+v", d)
		}
		rec.setErr(&SendError{Text: "HTTP 404", Permanent: true})
		perm := publish(events.Event{Type: events.NginxReloadFailed, Key: "t2", Title: "perm"})
		deliver()
		if d := delivery(perm.ID); d.Status != "failed" || d.Reason != "permanent_error" || d.Attempts != 1 || d.LastError != "HTTP 404" {
			t.Fatalf("permanent failure: %+v", d)
		}
		rec.setErr(nil)

		// A delivery still pending 24 h after it was created expires unsent.
		old := publish(events.Event{Type: events.NginxReloadFailed, Key: "t3", Title: "old"})
		clk.set(clk.now().Add(25 * time.Hour))
		before = rec.count()
		deliver()
		if d := delivery(old.ID); d.Status != "failed" || d.Reason != "expired" || rec.count() != before {
			t.Fatalf("expired: %+v, %d sends", d, rec.count()-before)
		}

		// Expiry watcher: only the certificate that expires within 14 days is published, a warning at 5 days left.
		// Rule r3 ("*", repeat 0) matches it.
		notAfter := clk.now().Add(5*24*time.Hour + time.Hour)
		svc.certs = fakeCertLister{
			{ID: "c-soon", Name: "Soon", Source: certs.SourceCustom, Domains: []string{"a.example.com"}, CertPEM: "pem", NotAfter: notAfter},
			{ID: "c-later", Name: "Later", Source: certs.SourceCustom, CertPEM: "pem", NotAfter: clk.now().Add(40 * 24 * time.Hour)},
		}
		expiry := func(sev events.Severity, stage, days string) Delivery {
			t.Helper()
			if err := svc.checkExpiry(ctx); err != nil {
				t.Fatal(err)
			}
			if len(svc.queue) != 1 {
				t.Fatalf("expiry published %d events, want 1", len(svc.queue))
			}
			op := <-svc.queue
			if e := op.event; e.Type != events.CertExpiring || e.Severity != sev ||
				e.Key != "c-soon:"+strconv.FormatInt(notAfter.Unix(), 10)+":"+stage || e.Fields["days_left"] != days {
				t.Fatalf("expiry event: %+v", e)
			}
			if err := svc.handle(ctx, op); err != nil {
				t.Fatal(err)
			}
			list, err := svc.ListEvents(ctx, 1, nil, "")
			if err != nil || len(list) != 1 {
				t.Fatalf("events: %v %v", list, err)
			}
			return delivery(list[0].ID)
		}
		if d := expiry(events.Warning, "warning", "5"); d.Status != "pending" {
			t.Fatalf("expiry warning: %+v", d)
		}
		if d := expiry(events.Warning, "warning", "5"); d.Status != "suppressed" {
			t.Fatalf("expiry warning again: %+v", d)
		}
		// 2 days left: the stage changes to critical, a new key, so the rule notifies again.
		clk.set(notAfter.Add(-2*24*time.Hour - time.Hour))
		if d := expiry(events.Critical, "critical", "2"); d.Status != "pending" {
			t.Fatalf("expiry critical: %+v", d)
		}

		// Shutdown: Run with a cancelled context stores the queued events and sends nothing.
		for _, k := range []string{"s1", "s2", "s3"} {
			svc.Publish(events.Event{Type: events.NginxReloadFailed, Key: k, Title: "shutdown " + k})
		}
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		svc.Run(cctx)
		var n int
		if err := s.DB.QueryRowContext(ctx, s.Rebind("SELECT COUNT(*) FROM notify_events WHERE event_key IN ('s1', 's2', 's3')")).Scan(&n); err != nil || n != 3 {
			t.Fatalf("stored at shutdown: %d %v", n, err)
		}
		if rec.count() != before {
			t.Fatalf("sent at shutdown")
		}

		// Ruling 7: a new ntfy server needs the secrets again.
		nt, err := svc.CreateChannel(ctx, dispatchActor, Channel{Name: "nt", Type: "ntfy", Enabled: true,
			Config: map[string]string{"server_url": "https://ntfy.example.test"}, Secrets: map[string]string{"topic": "npme-test-topic"}}, false)
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.UpdateChannel(ctx, dispatchActor, nt.ID, Channel{Name: "nt", Type: "ntfy", Enabled: true,
			Config: map[string]string{"server_url": "https://other.example.test"}}, false)
		var ve *hosts.ValidationError
		if !errors.As(err, &ve) || ve.Field != "secrets" {
			t.Fatalf("server change without secrets: %v", err)
		}

		if _, err := svc.CreateRule(ctx, dispatchActor, Rule{Name: "bad", EventTypes: []string{"*"}, HostIDs: []string{"h9"}, ChannelIDs: []string{chA.ID}}, false); !errors.Is(err, hosts.ErrInvalid) {
			t.Fatalf("unknown host: %v", err)
		}

		// Test messages: a dry run sends nothing and uses no slot; 10 per minute, the 11th is refused.
		before = rec.count()
		if res, err := svc.TestChannel(ctx, dispatchActor, chA.ID, true); err != nil || !res.OK || rec.count() != before {
			t.Fatalf("dry run: %+v %v", res, err)
		}
		for i := range 11 {
			res, err := svc.TestChannel(ctx, dispatchActor, chA.ID, false)
			if i < 10 && (err != nil || !res.OK) {
				t.Fatalf("test %d: %+v %v", i+1, res, err)
			}
			if i == 10 && !errors.Is(err, ErrRateLimited) {
				t.Fatalf("11th test: %v", err)
			}
		}
		if rec.count() != before+10 {
			t.Fatalf("test sends: %d", rec.count()-before)
		}
	})
}

// TestRepeatEventStoredOnlyWhenSent: a repeat event that no rule sends leaves no row; one that a rule sends is
// stored with its pending delivery.
func TestRepeatEventStoredOnlyWhenSent(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
		clk := &testClock{t: t0}
		svc := New(Options{
			Store: s, Box: box, Audit: audit.NewLogger(s, clk.now), Location: time.UTC, Version: "1.0.0", Now: clk.now,
			Hosts: fakeHostLister{{ID: "h1", Name: "One", Kind: hosts.KindProxy}, {ID: "h2", Name: "Two", Kind: hosts.KindProxy},
				{ID: "h3", Name: "Three", Kind: hosts.KindProxy}},
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		ch, err := svc.CreateChannel(ctx, dispatchActor, Channel{Name: "a", Type: "webhook", Enabled: true,
			Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": "https://hooks.example.test/a"}}, false)
		if err != nil {
			t.Fatal(err)
		}
		rule := func(name, hostID string, repeat int) Rule {
			r, err := svc.CreateRule(ctx, dispatchActor, Rule{Name: name, Enabled: true, EventTypes: []string{events.MonitorDown},
				HostIDs: []string{hostID}, ChannelIDs: []string{ch.ID}, RepeatMinutes: repeat}, false)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		r0, r15 := rule("never", "h1", 0), rule("quarter", "h2", 15)
		if err := svc.repo.MarkSent(ctx, s.DB, r0.ID, events.MonitorDown, "m1", t0); err != nil {
			t.Fatal(err)
		}
		if err := svc.repo.MarkSent(ctx, s.DB, r15.ID, events.MonitorDown, "m2", t0); err != nil {
			t.Fatal(err)
		}
		count := func(table string) int {
			t.Helper()
			var n int
			if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		clk.set(t0.Add(16 * time.Minute))
		reminder := func(key, hostID string) {
			t.Helper()
			svc.Publish(events.Event{Type: events.MonitorDown, Key: key, Title: "Still down", HostIDs: []string{hostID}, Repeat: true})
			if err := svc.handle(ctx, <-svc.queue); err != nil {
				t.Fatal(err)
			}
		}

		reminder("m1", "h1")
		if ev, d := count("notify_events"), count("notify_deliveries"); ev != 0 || d != 0 {
			t.Fatalf("not sent: %d events, %d deliveries", ev, d)
		}
		reminder("m2", "h2")
		list, err := svc.ListEvents(ctx, 10, nil, "")
		if err != nil || len(list) != 1 || len(list[0].Deliveries) != 1 || list[0].Deliveries[0].RuleID != r15.ID ||
			list[0].Deliveries[0].Status != "pending" {
			t.Fatalf("sent: %+v %v", list, err)
		}

		// Reminders inside the rule's quiet hours are dropped, not held for the quiet end; the first one after
		// the quiet end is sent.
		rq, err := svc.CreateRule(ctx, dispatchActor, Rule{Name: "quiet", Enabled: true, EventTypes: []string{events.MonitorDown},
			HostIDs: []string{"h3"}, ChannelIDs: []string{ch.ID}, RepeatMinutes: 15, QuietStart: "10:00", QuietEnd: "12:00"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.repo.MarkSent(ctx, s.DB, rq.ID, events.MonitorDown, "m3", t0); err != nil {
			t.Fatal(err)
		}
		reminder("m3", "h3")
		clk.set(t0.Add(32 * time.Minute))
		reminder("m3", "h3")
		if ev, d := count("notify_events"), count("notify_deliveries"); ev != 1 || d != 1 {
			t.Fatalf("quiet hours: %d events, %d deliveries", ev, d)
		}
		clk.set(t0.Add(2*time.Hour + 5*time.Minute))
		reminder("m3", "h3")
		if ev, d := count("notify_events"), count("notify_deliveries"); ev != 2 || d != 2 {
			t.Fatalf("after quiet hours: %d events, %d deliveries", ev, d)
		}
	})
}

// A channel whose sealed secrets cannot be opened blocks nothing: events are stored, other channels deliver,
// its own delivery fails, and it can be listed and deleted.
func TestUnreadableChannelSecrets(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		clk := &testClock{t: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
		rec := &sendRecorder{}
		svc := New(Options{Store: s, Box: box, Audit: audit.NewLogger(s, clk.now), Location: time.UTC, Now: clk.now,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
		svc.send = rec.send
		var chans []Channel
		for _, name := range []string{"good", "bad"} {
			c, err := svc.CreateChannel(ctx, dispatchActor, Channel{Name: name, Type: "webhook", Enabled: true,
				Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": "https://hooks.example.test/" + name}}, false)
			if err != nil {
				t.Fatal(err)
			}
			chans = append(chans, c)
		}
		good, bad := chans[0], chans[1]
		r, err := svc.CreateRule(ctx, dispatchActor, Rule{Name: "all", Enabled: true, EventTypes: []string{"*"}, ChannelIDs: []string{good.ID, bad.ID}}, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.ExecContext(ctx, s.Rebind("UPDATE notify_channels SET secrets_sealed = ? WHERE id = ?"), "garbage", bad.ID); err != nil {
			t.Fatal(err)
		}

		svc.Publish(events.Event{Type: events.NginxReloadFailed, Key: "nginx", Title: "nginx failed"})
		if err := svc.handle(ctx, <-svc.queue); err != nil {
			t.Fatalf("event not stored: %v", err)
		}
		if err := svc.deliverDue(ctx); err != nil {
			t.Fatal(err)
		}
		if rec.count() != 1 {
			t.Fatalf("sends: %d, want 1 (good channel)", rec.count())
		}
		evs, err := svc.ListEvents(ctx, 1, nil, "")
		if err != nil || len(evs) != 1 || len(evs[0].Deliveries) != 2 {
			t.Fatalf("events: %+v %v", evs, err)
		}
		for _, d := range evs[0].Deliveries {
			switch d.ChannelID {
			case good.ID:
				if d.Status != "sent" {
					t.Fatalf("good delivery: %+v", d)
				}
			case bad.ID:
				if d.Status != "failed" || d.Reason != "permanent_error" || d.LastError != "cannot read channel secrets" {
					t.Fatalf("bad delivery: %+v", d)
				}
			}
		}

		if list, err := svc.ListChannels(ctx); err != nil || len(list) != 2 {
			t.Fatalf("list channels: %+v %v", list, err)
		}
		if _, err := svc.DeleteRule(ctx, dispatchActor, r.ID, false); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.DeleteChannel(ctx, dispatchActor, bad.ID, false); err != nil {
			t.Fatalf("delete channel: %v", err)
		}
	})
}
