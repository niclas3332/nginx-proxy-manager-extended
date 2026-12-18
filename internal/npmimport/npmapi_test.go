package npmimport

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/npmimport/npmtest"
)

const (
	fakeToken    = "fake-npm-token-123"
	fakePassword = "fake-secret-value-123"
)

// fakeNPM is a minimal NPM 2 API: the lists come from testdata/api, the certificate downloads are zips.
type fakeNPM struct {
	t        *testing.T
	twoFA    bool
	failDown map[int]bool
	zips     map[int][]byte
	badAuth  []string // paths that arrived without the bearer token
}

func certZip(t *testing.T, chain, key string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string]string{
		"cert3.pem": "ignored", "chain3.pem": "ignored", "fullchain3.pem": chain, "privkey3.pem": key, "../../evil.pem": "ignored",
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(data))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newFakeNPM(t *testing.T) (*fakeNPM, *httptest.Server) {
	t.Helper()
	f := &fakeNPM{t: t, failDown: map[int]bool{}, zips: map[int][]byte{}}
	exp := time.Now().Add(60 * 24 * time.Hour)
	c1, k1 := npmtest.SelfSigned(t, exp, "a.example.test", "www.a.example.test")
	c2, k2 := npmtest.SelfSigned(t, exp, "dns.example.test")
	f.zips[1], f.zips[2] = certZip(t, c1, k1), certZip(t, c2, k2)
	lists := map[string]string{
		"/api/nginx/proxy-hosts": "proxy-hosts.json", "/api/nginx/redirection-hosts": "redirection-hosts.json",
		"/api/nginx/dead-hosts": "dead-hosts.json", "/api/nginx/streams": "streams.json",
		"/api/nginx/access-lists": "access-lists.json", "/api/nginx/certificates": "certificates.json",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := strings.TrimSuffix(r.URL.Path, "/")
		switch {
		case r.URL.Path == "/api/":
			w.Write([]byte(`{"status":"OK","setup":true,"version":{"major":2,"minor":17,"revision":1}}`))
		case p == "/api/tokens":
			var in struct{ Identity, Secret string }
			json.NewDecoder(r.Body).Decode(&in)
			switch {
			case in.Identity != "admin@example.test" || in.Secret != fakePassword:
				w.WriteHeader(400)
				w.Write([]byte(`{"error":{"message":"No relevant user found"}}`))
			case f.twoFA:
				w.Write([]byte(`{"requires_2fa":true,"challenge_token":"fake-challenge"}`))
			default:
				w.Write([]byte(`{"token":"` + fakeToken + `","expires":"2027-01-01T00:00:00.000Z"}`))
			}
		case p == "/api/tokens/2fa":
			var in struct {
				ChallengeToken string `json:"challenge_token"`
				Code           string `json:"code"`
			}
			json.NewDecoder(r.Body).Decode(&in)
			if in.ChallengeToken != "fake-challenge" || in.Code != "123456" {
				w.WriteHeader(400)
				w.Write([]byte(`{"error":{"message":"Invalid verification code"}}`))
				return
			}
			w.Write([]byte(`{"token":"` + fakeToken + `","expires":"2027-01-01T00:00:00.000Z"}`))
		default:
			if r.Header.Get("Authorization") != "Bearer "+fakeToken {
				f.badAuth = append(f.badAuth, r.URL.Path)
				w.WriteHeader(401)
				return
			}
			if id, ok := strings.CutSuffix(strings.TrimPrefix(p, "/api/nginx/certificates/"), "/download"); ok && p != "/api/nginx/certificates" {
				n, _ := strconv.Atoi(id)
				if f.failDown[n] || f.zips[n] == nil {
					w.WriteHeader(500)
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Write(f.zips[n])
				return
			}
			file, ok := lists[p]
			if !ok {
				w.WriteHeader(404)
				return
			}
			b, err := os.ReadFile(filepath.Join("testdata", "api", file))
			if err != nil {
				t.Fatal(err)
			}
			w.Write(b)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return f, srv
}

func TestReadAPI(t *testing.T) {
	ctx := context.Background()
	conn := func(srv *httptest.Server) APIConn {
		return APIConn{URL: srv.URL + "/", Email: "admin@example.test", Password: fakePassword}
	}
	noPassword := func(t *testing.T, err error) {
		t.Helper()
		if err != nil && (strings.Contains(err.Error(), fakePassword) || strings.Contains(err.Error(), "123456")) {
			t.Errorf("error contains a login secret: %v", err)
		}
	}

	t.Run("snapshot and certificates", func(t *testing.T) {
		f, srv := newFakeNPM(t)
		snap, files, err := ReadAPI(ctx, srv.Client(), conn(srv))
		if err != nil {
			t.Fatal(err)
		}
		if len(f.badAuth) != 0 {
			t.Errorf("requests without the bearer token: %v", f.badAuth)
		}
		if !files.FromAPI || !files.FoundLetsEncrypt {
			t.Errorf("files flags: %+v", files)
		}
		if len(snap.ProxyHosts) != 1 {
			t.Fatalf("proxy hosts: %+v", snap.ProxyHosts)
		}
		h := snap.ProxyHosts[0]
		if len(h.Locations) != 2 || h.AccessListID != 1 || h.CertificateID != 1 || h.ForwardPort != 8080 || !h.Websockets {
			t.Errorf("proxy host: %+v", h)
		}
		if l := h.Locations[1]; l.ForwardHost != "192.0.2.12" || l.ForwardPath != "/files" || l.ForwardScheme != "https" {
			t.Errorf("location 2: %+v", l)
		}
		if len(snap.Redirections) != 1 || snap.Redirections[0].ForwardScheme != "auto" || snap.Redirections[0].ForwardCode != 301 {
			t.Errorf("redirections: %+v", snap.Redirections)
		}
		if len(snap.DeadHosts) != 1 || snap.DeadHosts[0].Domains[0] != "gone.example.test" {
			t.Errorf("dead hosts: %+v", snap.DeadHosts)
		}
		if len(snap.Streams) != 1 || !snap.Streams[0].TCP || !snap.Streams[0].UDP || snap.Streams[0].IncomingPort != 5353 {
			t.Errorf("streams: %+v", snap.Streams)
		}
		if len(snap.AccessLists) != 1 {
			t.Fatalf("access lists: %+v", snap.AccessLists)
		}
		al := snap.AccessLists[0]
		if !al.SatisfyAny || al.PassAuth || len(al.Users) != 2 || al.Users[0].Username != "alice" || al.Users[0].Password != "" ||
			len(al.Clients) != 2 || al.Clients[1].Directive != "deny" {
			t.Errorf("access list: %+v", al)
		}
		if len(snap.Certificates) != 3 {
			t.Fatalf("certificates: %+v", snap.Certificates)
		}
		if c := snap.Certificates[1]; !c.DNSChallenge || c.DNSProvider != "cloudflare" || c.DNSCredentials != "" {
			t.Errorf("dns certificate: %+v", c)
		}
		if len(files.LetsEncrypt) != 2 || files.LetsEncrypt[1].Chain == "" || files.LetsEncrypt[2].Key == "" || len(files.CustomSSL) != 0 {
			t.Errorf("pems: %d letsencrypt, %d custom", len(files.LetsEncrypt), len(files.CustomSSL))
		}
		if strings.Contains(files.LetsEncrypt[1].Chain, "ignored") {
			t.Errorf("chain is not fullchain3.pem")
		}
	})

	t.Run("2FA", func(t *testing.T) {
		f, srv := newFakeNPM(t)
		f.twoFA = true
		_, _, err := ReadAPI(ctx, srv.Client(), conn(srv))
		if !errors.Is(err, ErrAPI2FA) {
			t.Fatalf("without code: %v", err)
		}
		c := conn(srv)
		c.TOTPCode = "000000"
		if _, _, err := ReadAPI(ctx, srv.Client(), c); !errors.Is(err, ErrAPILogin) {
			t.Fatalf("wrong code: %v", err)
		} else {
			noPassword(t, err)
		}
		c.TOTPCode = "123456"
		if _, _, err := ReadAPI(ctx, srv.Client(), c); err != nil {
			t.Fatalf("right code: %v", err)
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		_, srv := newFakeNPM(t)
		c := conn(srv)
		c.Password = "fake-wrong-password"
		_, _, err := ReadAPI(ctx, srv.Client(), c)
		if !errors.Is(err, ErrAPILogin) {
			t.Fatalf("err = %v", err)
		}
		if strings.Contains(err.Error(), c.Password) {
			t.Errorf("error contains the password: %v", err)
		}
	})

	t.Run("failed download", func(t *testing.T) {
		f, srv := newFakeNPM(t)
		f.failDown[2] = true
		_, files, err := ReadAPI(ctx, srv.Client(), conn(srv))
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := files.LetsEncrypt[2]; ok || len(files.LetsEncrypt) != 1 {
			t.Errorf("letsencrypt: %v", files.LetsEncrypt)
		}
	})

	t.Run("not NPM", func(t *testing.T) {
		html := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<html>login " + fakePassword + "</html>"))
		}))
		defer html.Close()
		_, _, err := ReadAPI(ctx, html.Client(), APIConn{URL: html.URL, Email: "admin@example.test", Password: fakePassword})
		if !errors.Is(err, ErrAPIUnreachable) {
			t.Fatalf("html: %v", err)
		}
		noPassword(t, err)

		_, srv := newFakeNPM(t)
		redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, srv.URL+"/api/", http.StatusFound)
		}))
		defer redir.Close()
		_, _, err = ReadAPI(ctx, redir.Client(), APIConn{URL: redir.URL, Email: "admin@example.test", Password: fakePassword})
		if !errors.Is(err, ErrAPIUnreachable) || !strings.Contains(err.Error(), "port 81") {
			t.Fatalf("redirect: %v", err)
		}

		for _, bad := range []string{"", "ftp://example.test", "http://user:pw@example.test", "http://example.test/?a=b", "example.test:81"} {
			if _, _, err := ReadAPI(ctx, nil, APIConn{URL: bad, Email: "a", Password: "b"}); !errors.Is(err, ErrAPIUnreachable) {
				t.Errorf("url %q: %v", bad, err)
			}
		}
	})
}

func TestOpenAPIPlan(t *testing.T) {
	_, srv := newFakeNPM(t)
	snap, files, err := ReadAPI(context.Background(), srv.Client(), APIConn{URL: srv.URL, Email: "admin@example.test", Password: fakePassword})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(snap, files, Existing{}, Checkers{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if it := item(t, plan, "certificate:3"); it.Status != StatusBlocked || !hasIssue(it, "certificate_unavailable", "NPM's API does not return the private key") {
		t.Errorf("custom certificate: %+v", it)
	}
	it := item(t, plan, "certificate:2")
	if !hasIssue(it, "dns_credentials_not_exported", "create a DNS credential for cloudflare") || !hasIssue(it, "cert_custom_fallback", "") || it.Status != StatusNew {
		t.Errorf("dns certificate: %+v", it)
	}
	if it.Cert == nil || it.Cert.Source != certs.SourceCustom {
		t.Errorf("dns certificate is not imported as uploaded: %+v", it.Cert)
	}
	if it := item(t, plan, "access_list:1"); !hasIssue(it, "user_skipped", "hides access list passwords: set the password for alice") ||
		!hasIssue(it, "user_skipped", "for bob") {
		t.Errorf("access list: %+v", it)
	}
	it = item(t, plan, "certificate:1")
	if it.Status != StatusNew || hasIssue(it, "cert_reissue", "") || it.Cert == nil || it.Cert.Source != certs.SourceACME || it.Cert.CertPEM == "" {
		t.Errorf("letsencrypt certificate: %+v", it)
	}
}

// A secret shorter than 4 characters hides the whole message instead of garbling it, and an untrusted https
// certificate gets a hint.
func TestAPIErrorTexts(t *testing.T) {
	err := scrubAPIErr(unreachable("a bad answer at /api/"), "a", "")
	if !errors.Is(err, ErrAPIUnreachable) || strings.Contains(err.Error(), "bad") || !strings.Contains(err.Error(), "details hidden") {
		t.Errorf("short secret: %v", err)
	}
	if err := scrubAPIErr(unreachable("pw-secret-1 leaked"), "pw-secret-1"); strings.Contains(err.Error(), "pw-secret-1") || !strings.Contains(err.Error(), "leaked") {
		t.Errorf("long secret: %v", err)
	}

	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	_, _, err = ReadAPI(context.Background(), nil, APIConn{URL: srv.URL, Email: "admin@example.test", Password: fakePassword})
	if !errors.Is(err, ErrAPIUnreachable) || !strings.Contains(err.Error(), "certificate is not trusted") {
		t.Errorf("untrusted certificate: %v", err)
	}
}
