package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestPasskeyEndpoints(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	inner := f.handler
	f.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test-Admin") == "1" {
			r = r.WithContext(WithAdminRequest(r.Context(), "npme.example.test", "https://npme.example.test"))
		}
		inner.ServeHTTP(w, r)
	})
	var bodies []string
	do := func(method, path, body string, admin bool, cookie string) *httptest.ResponseRecorder {
		hdr := map[string]string{"X-NPME-Request": "1"}
		if admin {
			hdr["X-Test-Admin"] = "1"
		}
		rec := f.do(method, path, body, hdr, cookie)
		bodies = append(bodies, rec.Body.String())
		return rec
	}
	wantProblem := func(rec *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		if rec.Code != status || decode(t, rec)["code"] != code {
			t.Fatalf("want %d %s, got %d %s", status, code, rec.Code, rec.Body)
		}
	}
	// options returns the "options" object of a ceremony response as JSON text.
	options := func(rec *httptest.ResponseRecorder) (string, string) {
		t.Helper()
		if rec.Code != 200 {
			t.Fatalf("begin: %d %s", rec.Code, rec.Body)
		}
		m := decode(t, rec)
		raw, err := json.Marshal(m["options"])
		if err != nil {
			t.Fatal(err)
		}
		id, _ := m["ceremony_id"].(string)
		return id, string(raw)
	}

	cookie, _, err := f.deps.Sessions.Create(ctx, f.userID, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	wantProblem(do("POST", "/api/v1/auth/passkeys/registration", "", false, cookie), 409, "passkeys_unavailable")
	if m := decode(t, do("GET", "/api/v1/setup/status", "", false, "")); m["passkeys_available"] != false {
		t.Fatalf("status without admin host: %v", m)
	}
	if m := decode(t, do("GET", "/api/v1/setup/status", "", true, "")); m["passkeys_available"] != true {
		t.Fatalf("status through admin host: %v", m)
	}

	// Register a passkey through the API.
	rp := virtualwebauthn.RelyingParty{Name: "npme", ID: "npme.example.test", Origin: "https://npme.example.test"}
	authn := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	id, opts := options(do("POST", "/api/v1/auth/passkeys/registration", "", true, cookie))
	att, err := virtualwebauthn.ParseAttestationOptions(opts)
	if err != nil {
		t.Fatal(err)
	}
	resp := virtualwebauthn.CreateAttestationResponse(rp, authn, cred, *att)
	rec := do("POST", "/api/v1/auth/passkeys", `{"ceremony_id":"`+id+`","name":"Laptop","credential":`+resp+`}`, true, cookie)
	if rec.Code != 201 {
		t.Fatalf("finish registration: %d %s", rec.Code, rec.Body)
	}
	added := decode(t, rec)
	if added["rp_id"] != "npme.example.test" || added["name"] != "Laptop" {
		t.Fatalf("passkey %v", added)
	}
	keyID, _ := added["id"].(string)

	tok := f.token(t, authz.ScopeAuditRead)
	rec = f.do("GET", "/api/v1/auth/passkeys", "", map[string]string{"Authorization": "Bearer " + tok, "X-Test-Admin": "1"}, "")
	wantProblem(rec, 403, "session_required")

	if rec := do("POST", "/api/v1/auth/logout", "", true, cookie); rec.Code != 204 {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body)
	}

	// Sign in with the passkey.
	authn.AddCredential(cred)
	handle := uuid.MustParse(f.userID)
	authn.Options.UserHandle = handle[:]
	id, opts = options(do("POST", "/api/v1/auth/passkey-login/options", "", true, ""))
	asr, err := virtualwebauthn.ParseAssertionOptions(opts)
	if err != nil {
		t.Fatal(err)
	}
	finish := `{"ceremony_id":"` + id + `","credential":` + virtualwebauthn.CreateAssertionResponse(rp, authn, cred, *asr) + `}`
	rec = do("POST", "/api/v1/auth/passkey-login", finish, true, "")
	if rec.Code != 200 {
		t.Fatalf("passkey login: %d %s", rec.Code, rec.Body)
	}
	cookie = sessionCookieOf(t, rec)
	if rec := do("GET", "/api/v1/auth/me", "", false, cookie); rec.Code != 200 || decode(t, rec)["username"] != "admin" {
		t.Fatalf("me: %d %s", rec.Code, rec.Body)
	}
	wantProblem(do("POST", "/api/v1/auth/passkey-login", finish, true, ""), 401, "passkey_invalid")

	var stored string
	if err := f.deps.Store.DB.QueryRowContext(ctx, "SELECT credential_json FROM passkeys WHERE id = ?", keyID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	var sc struct {
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(stored), &sc); err != nil || sc.PublicKey == "" {
		t.Fatalf("stored credential: %v %q", err, sc.PublicKey)
	}
	if rec := do("GET", "/api/v1/auth/passkeys", "", true, cookie); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"available":true`) {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}

	if rec := do("PUT", "/api/v1/auth/passkeys/"+keyID, `{"name":"Phone"}`, false, cookie); rec.Code != 200 || decode(t, rec)["name"] != "Phone" {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	if rec := do("DELETE", "/api/v1/auth/passkeys/"+keyID, "", false, cookie); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}

	entries, err := f.deps.Audit.List(ctx, 100, nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		key := e.Action
		if m, _ := e.Details["method"].(string); m != "" {
			key += " " + m
		}
		seen[key] = true
	}
	for _, want := range []string{"auth.passkey_added", "auth.login passkey", "auth.login_failed passkey", "auth.passkey_deleted"} {
		if !seen[want] {
			t.Errorf("no audit entry %q; have %v", want, seen)
		}
	}
	for _, b := range append(bodies, f.logs.String()) {
		if strings.Contains(b, sc.PublicKey) {
			t.Fatalf("response or log contains the stored credential: %s", b)
		}
	}
}
