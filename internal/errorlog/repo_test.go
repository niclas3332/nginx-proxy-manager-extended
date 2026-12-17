package errorlog

import (
	"context"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestIncidentRepo(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		r := NewRepo(s, func() time.Time { return now })
		db := s.DB

		in := &Incident{HostID: "h1", StartedAt: now.Add(-3 * time.Hour), PeakBP: 1200, BaselineBP: 50, Errors: 30, Requests: 250, TopCause: "upstream_timeout"}
		if err := r.Insert(ctx, db, in); err != nil || in.ID == "" {
			t.Fatalf("insert: %v %q", err, in.ID)
		}
		open, err := r.Open(ctx, db)
		if err != nil || len(open) != 1 || open[0] != *in {
			t.Fatalf("open: %+v %v", open, err)
		}

		in.EndedAt, in.PeakBP, in.Errors, in.Requests = now.Add(-2*time.Hour), 2500, 80, 400
		if err := r.Update(ctx, db, *in); err != nil {
			t.Fatal(err)
		}
		if open, err := r.Open(ctx, db); err != nil || len(open) != 0 {
			t.Fatalf("open after close: %+v %v", open, err)
		}
		if l, err := r.List(ctx, db, IncidentFilter{OpenOnly: true}); err != nil || len(l) != 0 {
			t.Fatalf("list open only: %+v %v", l, err)
		}
		if l, err := r.List(ctx, db, IncidentFilter{HostID: "h1"}); err != nil || len(l) != 1 || l[0] != *in {
			t.Fatalf("list host: %+v %v", l, err)
		}

		// Two more incidents (open), newest first: c, b, in.
		b := &Incident{HostID: "h2", StartedAt: now.Add(-time.Hour), TopCause: "bad_gateway"}
		c := &Incident{HostID: "h3", StartedAt: now.Add(-time.Minute), TopCause: "server_error"}
		for _, i := range []*Incident{b, c} {
			if err := r.Insert(ctx, db, i); err != nil {
				t.Fatal(err)
			}
		}
		page, err := r.List(ctx, db, IncidentFilter{Limit: 2})
		if err != nil || len(page) != 2 || page[0].ID != c.ID || page[1].ID != b.ID {
			t.Fatalf("page 1: %+v %v", page, err)
		}
		cur := audit.Cursor{TS: page[1].StartedAt.UnixMilli(), ID: page[1].ID}
		if page, err := r.List(ctx, db, IncidentFilter{Limit: 2, Cursor: &cur}); err != nil || len(page) != 1 || page[0].ID != in.ID {
			t.Fatalf("page 2: %+v %v", page, err)
		}

		if n, err := r.Prune(ctx, now.Add(time.Hour)); err != nil || n != 1 {
			t.Fatalf("prune: %d %v", n, err)
		}
		if l, err := r.List(ctx, db, IncidentFilter{}); err != nil || len(l) != 2 {
			t.Fatalf("after prune: %+v %v", l, err)
		}

		if st, invalid, err := LoadSettings(ctx, s); err != nil || invalid || st != DefaultSettings() {
			t.Fatalf("default settings: %+v %v %v", st, invalid, err)
		}
		if err := s.KVSet(ctx, "errors.settings", `{"factor": 0.5}`); err != nil {
			t.Fatal(err)
		}
		if st, invalid, err := LoadSettings(ctx, s); err != nil || !invalid || st != DefaultSettings() {
			t.Fatalf("invalid settings: %+v %v %v", st, invalid, err)
		}

		// One active block per address; released rows do not count.
		ins := s.Rebind("INSERT INTO scanner_blocks (id, ip, reason, note, patterns_json, host_ids_json, hits, created_at, created_by, expires_at, released_at, released_by) " +
			"VALUES (?, '192.0.2.7', 'auto', '', '[]', '[]', 5, 1, 'scanner', 0, ?, ?)")
		if _, err := db.ExecContext(ctx, ins, "b1", 2, "expired"); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, ins, "b2", 0, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, ins, "b3", 0, ""); !store.IsUniqueViolation(err) {
			t.Fatalf("second active block: %v", err)
		}
	})
}
