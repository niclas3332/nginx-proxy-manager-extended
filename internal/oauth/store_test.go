package oauth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// TestPruneGrantsWithoutRefresh: a grant whose refresh token row is gone can never be used again; the prune revokes
// it, so it no longer counts to the cap of 100.
func TestPruneGrantsWithoutRefresh(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		clock := newClock()
		e := &flowEnv{t: t, ctx: context.Background(), clock: clock, tokens: authz.NewTokens(s, clock.Now)}
		e.svc = New(Options{Store: s, Tokens: e.tokens, Now: clock.Now, Version: "test"})
		e.clientA = e.register("1")

		keep, lost := e.pair(e.clientA, 90), e.pair(e.clientA, 90)
		p, err := e.svc.Authenticate(e.ctx, lost.AccessToken, testResource, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.ExecContext(e.ctx, s.Rebind("DELETE FROM oauth_tokens WHERE grant_id = ? AND kind = 'refresh'"), p.TokenID); err != nil {
			t.Fatal(err)
		}
		if n, err := e.svc.countActiveGrants(e.ctx, s.DB); err != nil || n != 2 {
			t.Fatalf("before prune: %d %v", n, err)
		}
		if err := e.svc.prune(e.ctx); err != nil {
			t.Fatal(err)
		}
		if n, err := e.svc.countActiveGrants(e.ctx, s.DB); err != nil || n != 1 {
			t.Fatalf("after prune: %d active grants, %v", n, err)
		}
		if !e.valid(keep.AccessToken) || e.valid(lost.AccessToken) {
			t.Fatal("prune revoked the wrong grant")
		}
		if _, oe := e.refresh(e.clientA, keep.RefreshToken); oe != nil {
			t.Fatalf("refresh of the kept grant: %+v", oe)
		}
	})
}

// TestWindowKeepsBlockedKey: a key at its limit survives a flood of new keys in a full table.
func TestWindowKeepsBlockedKey(t *testing.T) {
	w := newWindow(3, time.Hour)
	now := time.Now()
	for range 3 {
		w.add("192.0.2.66", now)
	}
	for i := range 20000 {
		if _, ok := w.take(fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff), now); !ok {
			t.Fatalf("new key %d refused", i)
		}
	}
	if len(w.hits) > maxWindowKeys {
		t.Fatalf("%d keys", len(w.hits))
	}
	if _, full := w.full("192.0.2.66", now); !full {
		t.Fatal("the blocked key was evicted")
	}
}
