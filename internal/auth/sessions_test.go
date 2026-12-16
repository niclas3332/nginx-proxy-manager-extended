package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time      { return c.t }
func (c *fakeClock) Add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *fakeClock               { return &fakeClock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)} }

func newSessionFixture(t *testing.T, s *store.Store) (*Sessions, *fakeClock, string) {
	t.Helper()
	user, err := NewUsers(s).Create(context.Background(), "admin", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	clock := newClock()
	return NewSessions(s, clock.Now), clock, user.ID
}

func TestSessionIdleTimeout(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		sessions, clock, uid := newSessionFixture(t, s)
		token, _, err := sessions.Create(ctx, uid, "1.2.3.4", "ua")
		if err != nil {
			t.Fatal(err)
		}
		clock.Add(23 * time.Hour)
		if _, err := sessions.Lookup(ctx, token); err != nil {
			t.Fatalf("lookup at +23h: %v", err)
		}
		clock.Add(24 * time.Hour) // +47h, sliding
		if _, err := sessions.Lookup(ctx, token); err != nil {
			t.Fatalf("lookup at +47h: %v", err)
		}
		clock.Add(24*time.Hour + time.Second)
		if _, err := sessions.Lookup(ctx, token); !errors.Is(err, ErrSessionInvalid) {
			t.Fatalf("err = %v, want ErrSessionInvalid", err)
		}
	})
}

func TestSessionAbsoluteTimeout(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		sessions, clock, uid := newSessionFixture(t, s)
		token, _, err := sessions.Create(ctx, uid, "1.2.3.4", "ua")
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 7*24-1; i++ {
			clock.Add(time.Hour)
			if _, err := sessions.Lookup(ctx, token); err != nil {
				t.Fatalf("lookup at +%dh: %v", i+1, err)
			}
		}
		clock.Add(time.Hour + time.Second) // +7d+1s
		if _, err := sessions.Lookup(ctx, token); !errors.Is(err, ErrSessionInvalid) {
			t.Fatalf("err = %v, want ErrSessionInvalid", err)
		}
	})
}

func TestSessionTokenStoredHashed(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		sessions, _, uid := newSessionFixture(t, s)
		token, sess, err := sessions.Create(ctx, uid, "1.2.3.4", "ua")
		if err != nil {
			t.Fatal(err)
		}
		rows, err := s.DB.QueryContext(ctx, "SELECT id, token_hash, user_id, ip, user_agent FROM sessions")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		n := 0
		for rows.Next() {
			n++
			var id, hash, user, ip, ua string
			if err := rows.Scan(&id, &hash, &user, &ip, &ua); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.Join([]string{id, hash, user, ip, ua}, "|"), token) {
				t.Fatal("raw token found in sessions table")
			}
			if id != sess.ID {
				t.Fatalf("id = %q, want %q", id, sess.ID)
			}
		}
		if n != 1 {
			t.Fatalf("rows = %d, want 1", n)
		}
	})
}

func TestDeleteExpired(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		sessions, clock, uid := newSessionFixture(t, s)
		create := func() string {
			token, _, err := sessions.Create(ctx, uid, "1.2.3.4", "ua")
			if err != nil {
				t.Fatal(err)
			}
			return token
		}
		expired := create()
		for i := 0; i < 7; i++ { // expired stays in use until +161 h
			clock.Add(23 * time.Hour)
			if _, err := sessions.Lookup(ctx, expired); err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				create() // idle: never used again
			}
		}
		clock.Add(8 * time.Hour) // +169 h: expired is past its 7 days but was seen 8 h ago
		valid := create()
		n, err := sessions.DeleteExpired(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n != 2 {
			t.Fatalf("deleted %d sessions, want 2", n)
		}
		if _, err := sessions.Lookup(ctx, valid); err != nil {
			t.Fatalf("valid session after DeleteExpired: %v", err)
		}
	})
}
