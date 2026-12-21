package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// A hostname entry: its resolved address is actively blocked and released with released_by allow_list, then never
// blocked; a 21st name is refused with a validation error.
func TestHostnameAllow(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	admin := authz.SessionPrincipal("u1", "admin")
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		now := func() time.Time { return t0 }
		ip := netip.MustParseAddr("198.51.100.7")
		w := hostwatch.New(st, func(_ context.Context, name string) ([]netip.Addr, error) {
			if name == "home.example.org" {
				return []netip.Addr{ip}, nil
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
		}, now, nil)
		s := New(Options{Store: st, BlockDir: t.TempDir() + "/blocks", Now: now})
		s.SetWatcher(w)
		if err := s.Load(ctx); err != nil {
			t.Fatal(err)
		}
		b, _, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: ip.String()}, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NormalizeHostname("Home.Example.org."); err != nil {
			t.Fatal(err)
		}
		name, added, res, released, err := s.AddAllowHost(ctx, admin, "192.0.2.1", "Home.Example.org.", false)
		if err != nil || !added || name != "home.example.org" || len(res.Addrs) != 1 || res.Addrs[0] != ip || released != 1 {
			t.Fatalf("AddAllowHost = %q %v %+v %d %v", name, added, res, released, err)
		}
		got, err := s.repo.Get(ctx, st.DB, b.ID)
		if err != nil || got.ReleasedBy != releasedByAllowList || s.Blockable(ip) {
			t.Fatalf("after the add: %+v %v, blockable %v", got, err, s.Blockable(ip))
		}
		if _, _, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: ip.String()}, false); !errors.Is(err, ErrNotBlockable) {
			t.Fatalf("manual block of the resolved address: %v", err)
		}
		if own := s.OwnPrefixes(); len(own) != 1 || own[0].String() != "198.51.100.7/32" {
			t.Fatalf("own prefixes %v", own)
		}
		for i := range 19 {
			if _, _, _, _, err := s.AddAllowHost(ctx, admin, "192.0.2.1", fmt.Sprintf("h%d.example.org", i), false); err != nil {
				t.Fatal(err)
			}
		}
		var verr *hosts.ValidationError
		if _, _, _, _, err := s.AddAllowHost(ctx, admin, "192.0.2.1", "h21.example.org", false); !errors.As(err, &verr) {
			t.Fatalf("21st name: %v", err)
		}
		if err := s.RemoveAllowHost(ctx, admin, "192.0.2.1", "home.example.org", false); err != nil || !s.Blockable(ip) {
			t.Fatalf("remove: %v, blockable %v", err, s.Blockable(ip))
		}
	})
}
