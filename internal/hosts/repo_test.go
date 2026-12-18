package hosts

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func testRepo(s *store.Store) *Repo {
	return NewRepo(s, func() time.Time { return time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC) })
}

func proxyHost(name string, domains ...string) *Host {
	return &Host{
		Name: name, Kind: KindProxy, Enabled: true, Domains: domains,
		Proxy: &ProxyConfig{
			Scheme: "http", Host: "app", Port: 8080, Websockets: true,
			Locations: []Location{{Path: "/api", Scheme: "http", Host: "api", Port: 9000}},
		},
		Network: NetworkPolicy{Mode: "local", Deny: "403"},
	}
}

func TestHostRoundTrip(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, r := context.Background(), testRepo(s)
		h := proxyHost("web", "a.example.com", "b.example.com")
		if err := r.CreateHost(ctx, s.DB, h); err != nil {
			t.Fatal(err)
		}
		if h.ID == "" || h.CreatedAt.IsZero() || h.UpdatedAt.IsZero() {
			t.Fatalf("id and times not set: %+v", h)
		}
		got, err := r.GetHost(ctx, s.DB, h.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, *h) {
			t.Fatalf("round trip differs:\n got %+v\nwant %+v", got, *h)
		}

		h.Domains = []string{"c.example.com"}
		if err := r.UpdateHost(ctx, s.DB, h); err != nil {
			t.Fatal(err)
		}
		other := proxyHost("other", "a.example.com")
		if err := r.CreateHost(ctx, s.DB, other); err != nil {
			t.Fatalf("old domain should be free again: %v", err)
		}
	})
}

func TestHostPrivacy(t *testing.T) {
	h := validProxy()
	h.Privacy = "anonymous"
	if err := h.Normalize(); err != nil {
		t.Fatalf("anonymous: %v", err)
	}
	var ve *ValidationError
	h.Privacy = "bogus"
	if err := h.Validate(); !errors.As(err, &ve) || ve.Field != "privacy" {
		t.Fatalf("bogus: err = %v, want field privacy", err)
	}
	stream := &Host{Name: "s", Kind: KindStream, Stream: &StreamConfig{Port: 2222, Protocol: "tcp", Host: "10.0.0.5", ForwardPort: 22},
		Network: NetworkPolicy{Mode: "everyone"}, Privacy: "full"}
	if err := stream.Validate(); err == nil {
		t.Fatal("stream with privacy full must be rejected")
	}

	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, r := context.Background(), testRepo(s)
		h := proxyHost("web", "a.example.com")
		h.Privacy = "no_ip"
		if err := r.CreateHost(ctx, s.DB, h); err != nil {
			t.Fatal(err)
		}
		h.Privacy = "off"
		if err := r.UpdateHost(ctx, s.DB, h); err != nil {
			t.Fatal(err)
		}
		if got, err := r.GetHost(ctx, s.DB, h.ID); err != nil || got.Privacy != "off" {
			t.Fatalf("privacy = %q, err %v; want off", got.Privacy, err)
		}
	})
}

func TestDomainTakenAcrossHosts(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, r := context.Background(), testRepo(s)
		first := proxyHost("one", "a.example.com")
		if err := r.CreateHost(ctx, s.DB, first); err != nil {
			t.Fatal(err)
		}
		err := r.CreateHost(ctx, s.DB, proxyHost("two", "x.example.com", "a.example.com"))
		var dt *DomainTakenError
		if !errors.As(err, &dt) || dt.Domain != "a.example.com" || dt.HostID != first.ID {
			t.Fatalf("want DomainTakenError for a.example.com, got %v", err)
		}
		if !errors.Is(err, ErrConflict) {
			t.Fatal("DomainTakenError must match ErrConflict")
		}
	})
}

func TestAccessListInUse(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, r := context.Background(), testRepo(s)
		al := &AccessList{Name: "team", Satisfy: "all", Users: []BasicUser{{Username: "bob", PasswordHash: "$2a$hash"}}}
		if err := r.CreateAccessList(ctx, s.DB, al); err != nil {
			t.Fatal(err)
		}
		h := proxyHost("web", "a.example.com")
		h.AccessListID = al.ID
		if err := r.CreateHost(ctx, s.DB, h); err != nil {
			t.Fatal(err)
		}
		if err := r.DeleteAccessList(ctx, s.DB, al.ID); !errors.Is(err, ErrInUse) {
			t.Fatalf("want ErrInUse, got %v", err)
		}
		if err := r.DeleteHost(ctx, s.DB, h.ID); err != nil {
			t.Fatal(err)
		}
		if err := r.DeleteAccessList(ctx, s.DB, al.ID); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSeedDefaultsOnce(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, r := context.Background(), testRepo(s)
		for range 2 {
			if err := r.SeedDefaults(ctx, s.DB); err != nil {
				t.Fatal(err)
			}
		}
		profiles, err := r.ListProxyProfiles(ctx, s.DB)
		if err != nil {
			t.Fatal(err)
		}
		if len(profiles) != 1 || profiles[0].Name != "Cloudflare" || profiles[0].Kind != "cloudflare" ||
			profiles[0].Header != "CF-Connecting-IP" || !profiles[0].Enabled || !profiles[0].AutoUpdate ||
			len(profiles[0].CIDRs) != len(CloudflareRanges) {
			t.Fatalf("unexpected profiles: %+v", profiles)
		}
	})
}

func TestParseCloudflareRanges(t *testing.T) {
	got, err := ParseCloudflareRanges("173.245.48.0/20\n\n 2400:cb00::/32 \r\n")
	if err != nil || !reflect.DeepEqual(got, []string{"173.245.48.0/20", "2400:cb00::/32"}) {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := ParseCloudflareRanges("<html>\n173.245.48.0/20\n"); err == nil {
		t.Fatal("html body must be rejected")
	}
	for _, body := range []string{"0.0.0.0/0\n", "::/0\n", "1.2.3.4/20\n"} {
		if _, err := ParseCloudflareRanges(body); err == nil {
			t.Fatalf("%q must be rejected", body)
		}
	}
	if _, err := ParseCloudflareRanges("\n\n"); err == nil {
		t.Fatal("empty body must be rejected")
	}
	if len(CloudflareRanges) == 0 || strings.Contains(strings.Join(CloudflareRanges, ""), "<") {
		t.Fatal("embedded ranges invalid")
	}
}

// TestLoadStateBadAppConfig: one unreadable apps.config_json does not fail LoadState; that app has no target (its
// hosts answer 503), the other apps load.
func TestLoadStateBadAppConfig(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, r := context.Background(), testRepo(s)
		for _, a := range []struct{ id, name, cfg string }{{"app-ok", "ok", `{"php":{"document_root":"public"}}`}, {"app-bad", "bad", `{"php":`}} {
			if _, err := s.DB.ExecContext(ctx, s.Rebind("INSERT INTO apps (id, name, uid, runtime_kind, runtime_version, config_json, env_sealed, port, "+
				"desired_state, stop_reason, active_version_id, previous_version_id, next_number, disk_bytes, created_at, updated_at) "+
				"VALUES (?, ?, ?, 'php', '8.4', ?, '', ?, 'running', '', 'v1', '', 2, 0, 1, 1)"),
				a.id, a.name, 200001+len(a.name), a.cfg, 20000+len(a.name)); err != nil {
				t.Fatal(err)
			}
		}
		st, err := r.LoadState(ctx, s.DB)
		if err != nil {
			t.Fatalf("LoadState: %v", err)
		}
		if ok := st.Apps["app-ok"]; ok.Port != 20002 || ok.DocumentRoot != "public" {
			t.Fatalf("good app: %+v", ok)
		}
		if bad, found := st.Apps["app-bad"]; found {
			t.Fatalf("bad app has a target: %+v", bad)
		}
	})
}
