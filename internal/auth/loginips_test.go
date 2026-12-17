package auth

import (
	"context"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestLoginIPs(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		clock := newClock()
		user, err := NewUsers(s).Create(ctx, "admin", testPassword)
		if err != nil {
			t.Fatal(err)
		}
		l := NewLoginIPs(s, clock.Now)
		for _, tc := range []struct {
			ip           string
			isNew, first bool
		}{
			{"192.0.2.1", true, true},
			{"192.0.2.1", false, false},
			{"2001:db8::1", true, false},
			{"2001:db8::2", false, false}, // same /64
		} {
			isNew, first, err := l.Seen(ctx, user.ID, tc.ip)
			if err != nil || isNew != tc.isNew || first != tc.first {
				t.Fatalf("Seen(%s) = %v, %v, %v; want %v, %v", tc.ip, isNew, first, err, tc.isNew, tc.first)
			}
		}
		n, err := l.Prune(ctx, clock.Now().Add(time.Hour))
		if err != nil || n != 2 {
			t.Fatalf("Prune = %d, %v; want 2", n, err)
		}
	})
}
