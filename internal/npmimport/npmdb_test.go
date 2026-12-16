package npmimport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/npmimport/npmtest"
)

func TestReadDB(t *testing.T) {
	ctx := context.Background()
	read := func(t *testing.T, drop ...string) Snapshot {
		t.Helper()
		path := filepath.Join(t.TempDir(), "database.sqlite")
		npmtest.WriteSQLite(t, path, npmtest.Default(t), drop...)
		db, err := OpenSQLite(path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		snap, err := ReadDB(ctx, db, "sqlite")
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}

	t.Run("full", func(t *testing.T) {
		s := read(t)
		if len(s.ProxyHosts) != 2 {
			t.Fatalf("proxy hosts = %d, want 2", len(s.ProxyHosts))
		}
		h := s.ProxyHosts[0]
		if len(h.Domains) != 2 || h.Domains[0] != "a.example.test" || h.ForwardHost != "app" || !h.Websockets {
			t.Fatalf("host 1 = %+v", h)
		}
		want := Location{Path: "/api", ForwardHost: "api", ForwardPath: "/v2", ForwardPort: 9000, ForwardScheme: "http"}
		if len(h.Locations) != 1 || h.Locations[0] != want {
			t.Fatalf("locations = %+v", h.Locations)
		}
		if h2 := s.ProxyHosts[1]; h2.Enabled || !h2.TrustForwardedProto {
			t.Fatalf("host 2 = %+v", h2)
		}
		if r := s.Redirections[0]; r.ForwardScheme != "auto" || r.ForwardCode != 301 {
			t.Fatalf("redirection = %+v", r)
		}
		if st := s.Streams[0]; !st.TCP || !st.UDP {
			t.Fatalf("stream = %+v", st)
		}
		l := s.AccessLists[0]
		if !l.SatisfyAny || l.PassAuth || l.Users[0].Password != "alice-secret-pw" || len(l.Clients) != 2 {
			t.Fatalf("list = %+v", l)
		}
		var c2, c3 Certificate
		for _, c := range s.Certificates {
			switch c.ID {
			case 2:
				c2 = c
			case 3:
				c3 = c
			}
		}
		if c2.DNSProvider != "cloudflare" || !strings.Contains(c2.DNSCredentials, "dns_cloudflare_api_token") {
			t.Fatalf("cert 2 = %+v", c2.DNSProvider)
		}
		if c3.CertPEM == "" || c3.KeyPEM == "" {
			t.Fatal("cert 3 has no PEM")
		}
	})

	t.Run("old NPM", func(t *testing.T) {
		s := read(t, "proxy_host.trust_forwarded_proto", "stream.certificate_id", "access_list.pass_auth")
		if s.ProxyHosts[1].TrustForwardedProto {
			t.Fatal("trust_forwarded_proto should default to false")
		}
		if !s.AccessLists[0].PassAuth {
			t.Fatal("pass_auth should default to true")
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "database.sqlite")
		npmtest.WriteSQLite(t, path, npmtest.Default(t))
		db, err := OpenSQLite(path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := ReadDB(cctx, db, "sqlite"); !errors.Is(err, ErrDatabase) {
			t.Fatalf("err = %v, want ErrDatabase", err)
		}
	})

	t.Run("empty file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "empty.sqlite")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		db, err := OpenSQLite(path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := ReadDB(ctx, db, "sqlite"); !errors.Is(err, ErrDatabase) {
			t.Fatalf("err = %v, want ErrDatabase", err)
		}
	})
}
