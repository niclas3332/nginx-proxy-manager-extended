package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestRefreshCloudflareKeepsRangesOnBadBody(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, ap, _ := setup(t, s)
		res, err := svc.CreateProxyProfile(ctx, actor, hosts.ProxyProfile{
			Name: "cf-test", Kind: "cloudflare", Header: "CF-Connecting-IP",
			CIDRs: []string{"192.0.2.0/24"}, Enabled: true, AutoUpdate: true,
		}, false)
		if err != nil {
			t.Fatal(err)
		}
		id, old := res.Item.ID, ap.activated
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		cidrs := func() []string {
			p, err := svc.GetProxyProfile(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			return p.CIDRs
		}

		refreshCloudflareOnce(ctx, svc, func(context.Context, string) (string, error) { return "<html>nope</html>", nil }, log)
		refreshCloudflareOnce(ctx, svc, func(context.Context, string) (string, error) { return "", errors.New("down") }, log)
		if !slices.Equal(cidrs(), []string{"192.0.2.0/24"}) || ap.activated != old {
			t.Fatalf("changed on bad body: %v", cidrs())
		}

		fetch := func(_ context.Context, url string) (string, error) {
			if url == cloudflareV4URL {
				return "198.51.100.0/24\n203.0.113.0/24\n", nil
			}
			return "2001:db8::/32\n", nil
		}
		refreshCloudflareOnce(ctx, svc, fetch, log)
		want := []string{"198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"}
		if !slices.Equal(cidrs(), want) || ap.activated != old+1 {
			t.Fatalf("cidrs %v activated %d", cidrs(), ap.activated)
		}
		refreshCloudflareOnce(ctx, svc, fetch, log) // same set: no update
		if ap.activated != old+1 {
			t.Fatalf("unchanged set was applied again")
		}

		// RefreshCloudflare returns when ctx is done.
		cctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { RefreshCloudflare(cctx, svc, fetch, time.Hour, log); close(done) }()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("RefreshCloudflare did not return")
		}
	})
}
