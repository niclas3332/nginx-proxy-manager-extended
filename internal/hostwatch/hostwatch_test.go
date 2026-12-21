package hostwatch_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// fakeDNS answers from a map; fail makes every lookup fail.
type fakeDNS struct {
	mu   sync.Mutex
	m    map[string][]netip.Addr
	fail bool
}

func (f *fakeDNS) lookup(_ context.Context, name string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return nil, errors.New("server misbehaving")
	}
	return f.m[name], nil
}

// Review Focus 1: the owner's name resolved once; after a restart every lookup fails, and the last good address
// (kv hostwatch.resolved) still comes back with the error set. A name with 20 addresses keeps 16.
func TestLastGoodAnswerSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	many := make([]netip.Addr, 0, 20)
	for i := range 20 {
		many = append(many, netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", 40-i)))
	}
	dns := &fakeDNS{m: map[string][]netip.Addr{
		"home.example.org": {netip.MustParseAddr("198.51.100.7")},
		"many.example.org": many,
	}}
	w := hostwatch.New(st, dns.lookup, nil, nil)
	if err := w.Load(ctx); err != nil {
		t.Fatal(err)
	}
	w.Set("scanner.local", []string{"home.example.org", "many.example.org"})
	got := w.ResolveNow(ctx, []string{"home.example.org", "many.example.org"})
	if r := got["home.example.org"]; len(r.Addrs) != 1 || r.Addrs[0].String() != "198.51.100.7" || r.Err != "" || r.At.IsZero() {
		t.Fatalf("first answer %+v", r)
	}
	if r := got["many.example.org"]; len(r.Addrs) != hostwatch.MaxAddrs || r.Addrs[0].String() != "203.0.113.21" {
		t.Fatalf("many: %d %v", len(r.Addrs), r.Addrs)
	}

	dns.mu.Lock()
	dns.fail = true
	dns.mu.Unlock()
	w2 := hostwatch.New(st, dns.lookup, nil, nil) // the restart
	if err := w2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	w2.Set("scanner.local", []string{"home.example.org"})
	changes := 0
	w2.OnChange(func() { changes++ })
	r := w2.ResolveNow(ctx, []string{"home.example.org"})["home.example.org"]
	if len(r.Addrs) != 1 || r.Addrs[0].String() != "198.51.100.7" || r.Err == "" {
		t.Fatalf("after the restart with DNS down: %+v", r)
	}
	if changes != 1 {
		t.Fatalf("change hook calls %d", changes)
	}
}

// review fix: a stored answer of an owner that registers late survives a write by another owner.
func TestLateOwnerKeepsStoredAnswer(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	dns := &fakeDNS{m: map[string][]netip.Addr{
		"home.example.org": {netip.MustParseAddr("198.51.100.7")},
		"late.example.org": {netip.MustParseAddr("198.51.100.8")},
	}}
	w := hostwatch.New(st, dns.lookup, nil, nil)
	w.Set("a", []string{"home.example.org"})
	w.Set("b", []string{"late.example.org"})
	w.ResolveNow(ctx, []string{"home.example.org", "late.example.org"})

	w2 := hostwatch.New(st, dns.lookup, nil, nil) // restart: owner a writes before owner b registers
	if err := w2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	w2.Set("a", []string{"home.example.org"})
	w2.ResolveNow(ctx, []string{"home.example.org"})

	dns.mu.Lock()
	dns.fail = true
	dns.mu.Unlock()
	w3 := hostwatch.New(st, dns.lookup, nil, nil)
	if err := w3.Load(ctx); err != nil {
		t.Fatal(err)
	}
	w3.Set("b", []string{"late.example.org"})
	if r := w3.Get("late.example.org"); len(r.Addrs) != 1 || r.Addrs[0].String() != "198.51.100.8" {
		t.Fatalf("late owner's stored answer: %+v", r)
	}
}
