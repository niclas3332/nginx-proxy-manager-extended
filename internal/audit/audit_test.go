package audit

import (
	"context"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

var base = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// steppingClock returns base, base+1s, base+2s, ... on each call.
func steppingClock() func() time.Time {
	n := 0
	return func() time.Time {
		t := base.Add(time.Duration(n) * time.Second)
		n++
		return t
	}
}

func TestRecordAndListNewestFirst(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		l := NewLogger(s, steppingClock())
		sess := authz.SessionPrincipal("u1", "admin")
		tok := authz.Principal{Kind: authz.PrincipalToken, UserID: "u1", TokenID: "t1", Label: "ci"}
		if err := l.Record(ctx, sess, "10.0.0.1", "auth.login", "user", "u1", nil); err != nil {
			t.Fatal(err)
		}
		if err := l.Record(ctx, tok, "10.0.0.2", "token.created", "token", "t2", map[string]any{"name": "x"}); err != nil {
			t.Fatal(err)
		}
		entries, err := l.List(ctx, 10, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 {
			t.Fatalf("got %d entries", len(entries))
		}
		first, second := entries[0], entries[1]
		if first.Action != "token.created" || second.Action != "auth.login" {
			t.Fatalf("wrong order: %s, %s", first.Action, second.Action)
		}
		if first.ActorKind != "token" || first.ActorID != "t1" || first.ActorLabel != "ci" || first.IP != "10.0.0.2" ||
			first.TargetKind != "token" || first.TargetID != "t2" || first.Details["name"] != "x" {
			t.Errorf("unexpected entry %+v", first)
		}
		if !first.Time.Equal(base.Add(time.Second)) || first.ID == "" {
			t.Errorf("unexpected id/time %+v", first)
		}
		if second.ActorKind != "session" || second.ActorID != "u1" || len(second.Details) != 0 {
			t.Errorf("unexpected entry %+v", second)
		}
	})
}

func TestListPagination(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		l := NewLogger(s, steppingClock())
		anon := authz.Principal{Kind: authz.PrincipalAnonymous, Label: "bob"}
		for i := 0; i < 5; i++ {
			if err := l.Record(ctx, anon, "1.2.3.4", "auth.login_failed", "", "", nil); err != nil {
				t.Fatal(err)
			}
		}
		page1, err := l.List(ctx, 2, nil)
		if err != nil || len(page1) != 2 {
			t.Fatalf("page1: %d %v", len(page1), err)
		}
		if !page1[0].Time.Equal(base.Add(4*time.Second)) || !page1[1].Time.Equal(base.Add(3*time.Second)) {
			t.Fatalf("page1 times: %v %v", page1[0].Time, page1[1].Time)
		}
		before := page1[1].Time
		page2, err := l.List(ctx, 10, &before)
		if err != nil || len(page2) != 3 {
			t.Fatalf("page2: %d %v", len(page2), err)
		}
		if !page2[0].Time.Equal(base.Add(2*time.Second)) || !page2[2].Time.Equal(base) {
			t.Fatalf("page2 times: %v %v", page2[0].Time, page2[2].Time)
		}
		if page2[0].ActorKind != "anonymous" || page2[0].ActorLabel != "bob" || page2[0].ActorID != "" {
			t.Errorf("unexpected anonymous entry %+v", page2[0])
		}
	})
}

func TestRecordStripsSecretKeys(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		l := NewLogger(s, steppingClock())
		p := authz.SessionPrincipal("u1", "admin")
		details := map[string]any{"password": "x", "Secret": "x", "TOKEN": "x", "code": "x", "name": "y"}
		if err := l.Record(ctx, p, "", "token.created", "", "", details); err != nil {
			t.Fatal(err)
		}
		if len(details) != 5 {
			t.Error("caller's map was modified")
		}
		var raw string
		if err := s.DB.QueryRowContext(ctx, "SELECT details_json FROM audit_log").Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if raw != `{"name":"y"}` {
			t.Fatalf("stored details %s", raw)
		}
	})
}

func TestFindCursorSameMillisecond(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		l := NewLogger(s, func() time.Time { return base })
		p := authz.SessionPrincipal("u1", "admin")
		for _, action := range []string{"host.created", "host.updated", "token.created"} {
			if err := l.Record(ctx, p, "", action, "", "", nil); err != nil {
				t.Fatal(err)
			}
		}
		seen := map[string]bool{}
		var after *Cursor
		for page := 0; page < 3; page++ {
			entries, err := l.Find(ctx, ListOptions{Limit: 2, After: after})
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				seen[e.ID] = true
			}
			if len(entries) < 2 {
				break
			}
			c, err := ParseCursor(CursorOf(entries[len(entries)-1]).String())
			if err != nil {
				t.Fatal(err)
			}
			after = &c
		}
		if len(seen) != 3 {
			t.Fatalf("saw %d of 3 entries", len(seen))
		}
		hosts, err := l.Find(ctx, ListOptions{Limit: 10, ActionPrefix: "host."})
		if err != nil || len(hosts) != 2 {
			t.Fatalf("action prefix: %d %v", len(hosts), err)
		}
	})
}

func TestParseCursor(t *testing.T) {
	c, err := ParseCursor("1700000000000.0190C1E2-7B3A-7C4D-8E5F-0A1B2C3D4E5F")
	if err != nil {
		t.Fatal(err)
	}
	if c.TS != 1700000000000 || c.ID != "0190c1e2-7b3a-7c4d-8e5f-0a1b2c3d4e5f" {
		t.Fatalf("cursor %+v", c)
	}
}
