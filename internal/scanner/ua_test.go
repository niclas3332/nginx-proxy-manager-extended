package scanner

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// MatchUA mirrors the nginx map of the user-agent file: a case-insensitive substring, the first pattern in order wins,
// and the pattern characters are literal (a custom a.b does not match axb, like the escaped regex [.]).
func TestMatchUA(t *testing.T) {
	set := DefaultSettings()
	set.UserAgents.Custom = []UAEntry{{Pattern: "a.b", Ban: true}}
	patterns := UAPatterns(set)
	for ua, want := range map[string]string{
		"Mozilla/5.0 zgrab/0.x":           "zgrab",
		"NMAP Scripting Engine":           "nmap scripting engine",
		"curl xa.by":                      "a.b",
		"Mozilla/5.0 (X11; Linux x86_64)": "",
		"axb":                             "",
	} {
		if got, ok := MatchUA(patterns, ua); got != want || ok != (want != "") {
			t.Errorf("MatchUA(%q) = %q %v, want %q", ua, got, ok, want)
		}
	}

	s := New(Options{})
	s.cfg.Store(buildConfig(set, false, hosts.State{}, nil))
	if m, ok := s.MatchUserAgent("x A.B y"); !ok || m != (UAMatch{Pattern: "a.b", Ban: true}) {
		t.Errorf("custom match = %+v %v", m, ok)
	}
	if m, ok := s.MatchUserAgent("l9scan"); !ok || m != (UAMatch{Pattern: "l9scan", Builtin: true}) {
		t.Errorf("built-in match = %+v %v", m, ok)
	}
	set.UserAgents.Enabled = false
	s.cfg.Store(buildConfig(set, false, hosts.State{}, nil))
	if m, ok := s.MatchUserAgent("l9scan"); ok {
		t.Errorf("rule off: match %+v", m)
	}
}

// The user-agent hook gets the effective list after Load and after every change: a local save, the fleet's rules, an
// override and the fleet reset.
func TestOnUserAgents(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	admin := authz.SessionPrincipal("u1", "admin")
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		var (
			mu    sync.Mutex
			got   []string
			calls int
		)
		s := New(Options{Store: st, BlockDir: t.TempDir() + "/blocks", Now: func() time.Time { return t0 }})
		s.SetOnUserAgents(func(l []string) {
			mu.Lock()
			got, calls = l, calls+1
			mu.Unlock()
		})
		check := func(step string, want []string) {
			t.Helper()
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(got, want) || calls == 0 {
				t.Fatalf("%s: list %v (%d calls), want %v", step, got, calls, want)
			}
		}
		check("before Load (blocker off)", []string{})
		if err := s.Load(ctx); err != nil {
			t.Fatal(err)
		}
		check("Load", BuiltinUserAgents)

		set := DefaultSettings()
		set.UserAgents.BuiltinOff = []string{"zgrab"}
		set.UserAgents.Custom = []UAEntry{{Pattern: "badbot"}}
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); err != nil {
			t.Fatal(err)
		}
		local := append(slices.DeleteFunc(slices.Clone(BuiltinUserAgents), func(p string) bool { return p == "zgrab" }), "badbot")
		check("local save", local)

		r := DefaultSettings().Rules()
		r.UserAgents.Custom = []UAEntry{{Pattern: "fleetbot"}}
		s.SetFleetRules(&r)
		fleet := append(slices.Clone(BuiltinUserAgents), "fleetbot")
		check("fleet rules", fleet)

		if err := s.SetRuleOverrides(ctx, admin, "192.0.2.1", []string{RuleUserAgents}, false); err != nil {
			t.Fatal(err)
		}
		check("override", []string{})
		if err := s.ClearRuleOverrides(ctx); err != nil {
			t.Fatal(err)
		}
		check("overrides cleared", fleet)
		s.SetFleetRules(nil)
		check("fleet rules gone", local)
	})
}
