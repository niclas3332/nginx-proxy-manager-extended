package uptime

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

func authMonitor(url string) Monitor {
	m := DefaultMonitor(TypeHTTP)
	m.Name, m.HTTP.URL = "api", url
	m.HTTP.Headers = []HTTPHeader{{Name: "x-api-key", Value: "k-123456", Secret: true}, {Name: "X-Env", Value: "prod"}}
	m.HTTP.BasicAuthUser, m.HTTP.BasicAuthPassword = "probe", "pw-secret"
	return m
}

// Secret header values and the basic auth password are sealed, never in config_json, kept on an update without them
// while the URL's server stays, and required again for another server.
func TestMonitorSecrets(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{Store: st, Box: box})
	v, err := s.CreateMonitor(ctx, proxy.Actor{}, authMonitor("https://api.example.test/health"), false)
	if err != nil {
		t.Fatal(err)
	}
	var cfg, sealed string
	if err := st.DB.QueryRowContext(ctx, "SELECT config_json, secrets_sealed FROM uptime_monitors WHERE id = ?", v.ID).Scan(&cfg, &sealed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cfg, "k-123456") || strings.Contains(cfg, "pw-secret") || !strings.Contains(cfg, "X-Api-Key") || !strings.Contains(cfg, "prod") ||
		sealed == "" || strings.Contains(sealed, "k-123456") {
		t.Fatalf("stored config %s / sealed %q", cfg, sealed)
	}
	got, err := s.GetMonitor(ctx, v.ID)
	if err != nil || got.HTTP.Headers[0].Value != "k-123456" || got.HTTP.BasicAuthPassword != "pw-secret" {
		t.Fatalf("read back %+v %v", got.HTTP, err)
	}

	// An update without the secrets keeps them.
	in := authMonitor("https://api.example.test/other")
	in.HTTP.Headers[0].Value, in.HTTP.Headers[0].Keep = "", true
	in.HTTP.BasicAuthPassword, in.HTTP.BasicAuthKeep = "", true
	if _, err := s.UpdateMonitor(ctx, proxy.Actor{}, v.ID, in, false); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetMonitor(ctx, v.ID)
	if got.HTTP.Headers[0].Value != "k-123456" || got.HTTP.BasicAuthPassword != "pw-secret" || got.HTTP.URL != "https://api.example.test/other" {
		t.Fatalf("kept %+v", got.HTTP)
	}

	// Another server: the secrets must be sent again.
	in = authMonitor("https://evil.example.test/")
	in.HTTP.Headers[0].Value, in.HTTP.Headers[0].Keep = "", true
	if _, err := s.UpdateMonitor(ctx, proxy.Actor{}, v.ID, in, true); fieldOf(err) != "http.headers[0].value" {
		t.Fatalf("other server: %v", err)
	}
	// A new monitor has nothing to keep.
	in = authMonitor("https://api.example.test/")
	in.HTTP.BasicAuthPassword, in.HTTP.BasicAuthKeep = "", true
	if _, err := s.CreateMonitor(ctx, proxy.Actor{}, in, true); fieldOf(err) != "http.basic_auth_password" {
		t.Fatalf("create without password: %v", err)
	}
	// Reserved and duplicate names.
	for _, name := range []string{"Host", "x-env"} {
		in = authMonitor("https://api.example.test/")
		in.HTTP.Headers = append(in.HTTP.Headers, HTTPHeader{Name: name, Value: "x"})
		if _, err := s.CreateMonitor(ctx, proxy.Actor{}, in, true); fieldOf(err) != "http.headers[2].name" {
			t.Fatalf("header %s: %v", name, err)
		}
	}
}

// The probe sends the headers and basic auth, and drops the secrets on a redirect to another server.
func TestProbeHTTPAuth(t *testing.T) {
	var other http.Header
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { other = r.Header.Clone() }))
	defer foreign.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pw, ok := r.BasicAuth()
		if r.Header.Get("X-Api-Key") != "k-123456" || r.Header.Get("X-Env") != "prod" || !ok || user != "probe" || pw != "pw-secret" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/away" {
			http.Redirect(w, r, foreign.URL+"/", http.StatusFound)
		}
	}))
	defer srv.Close()
	p := &Prober{Version: "test"}
	m := authMonitor(srv.URL + "/")
	if out := checkWithin(t, p, m, 5*time.Second, 5*time.Second); !out.OK {
		t.Fatalf("auth check: %+v", out)
	}
	m.HTTP.URL = srv.URL + "/away"
	if out := checkWithin(t, p, m, 5*time.Second, 5*time.Second); !out.OK {
		t.Fatalf("redirect check: %+v", out)
	}
	if other == nil || other.Get("X-Api-Key") != "" || other.Get("Authorization") != "" || other.Get("X-Env") != "prod" {
		t.Fatalf("headers at the other server: %v", other)
	}
}
