package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso/ssotest"
)

func TestOIDCEndpoints(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	idp := ssotest.New(t)
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	f.deps.SSO = sso.New(sso.Options{Store: f.deps.Store, Box: box, Client: idp.Client(), Now: f.deps.Now, Log: f.deps.Log})
	inner, _ := New(f.deps)
	f.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test-Admin") == "1" {
			r = r.WithContext(WithAdminRequest(r.Context(), "npme.example.test", "https://npme.example.test"))
		}
		inner.ServeHTTP(w, r)
	})
	session := f.sessionCookie(t)
	// do sends a request; flow is the __Host-npme_oidc cookie value ("" none).
	do := func(method, path, body string, admin bool, cookie, flow string) *httptest.ResponseRecorder {
		hdr := map[string]string{"X-NPME-Request": "1"}
		if admin {
			hdr["X-Test-Admin"] = "1"
		}
		if flow != "" {
			hdr["Cookie"] = oidcCookie + "=" + flow
		}
		return f.do(method, path, body, hdr, cookie)
	}
	wantProblem := func(rec *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		if rec.Code != status || decode(t, rec)["code"] != code {
			t.Fatalf("want %d %s, got %d %s", status, code, rec.Code, rec.Body)
		}
	}
	cookieOf := func(rec *httptest.ResponseRecorder, name string) *http.Cookie {
		for _, c := range rec.Result().Cookies() {
			if c.Name == name {
				return c
			}
		}
		return nil
	}
	// begin starts a flow and returns the provider URL and the flow cookie.
	begin := func(path, body, cookie string) (string, string) {
		t.Helper()
		rec := do("POST", path, body, true, cookie, "")
		c := cookieOf(rec, oidcCookie)
		if rec.Code != 200 || c == nil || c.SameSite != http.SameSiteLaxMode || !c.HttpOnly || !c.Secure {
			t.Fatalf("begin %s: %d %s %v", path, rec.Code, rec.Body, c)
		}
		to, _ := decode(t, rec)["redirect_to"].(string)
		return to, c.Value
	}
	// callback plays the provider's redirect back and returns the answer.
	callback := func(authURL, flow string, admin bool) *httptest.ResponseRecorder {
		t.Helper()
		q := idp.Authorize(t, authURL, "user-1")
		rec := do("GET", oidcCallbackPath+"?"+q.Encode(), "", admin, "", flow)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("callback: %d %s", rec.Code, rec.Body)
		}
		return rec
	}
	location := func(rec *httptest.ResponseRecorder) string { return rec.Header().Get("Location") }

	// Settings: a token without settings:write cannot change them; the secret is never returned.
	settings := `{"enabled":true,"issuer":"` + idp.URL() + `","client_id":"npme-test","display_name":"Example IdP","client_secret":"fake-client-secret"}`
	tok := f.token(t, authz.ScopeTokensRead)
	rec := f.do("PUT", "/api/v1/settings/oidc", settings, map[string]string{"Authorization": "Bearer " + tok}, "")
	wantProblem(rec, 403, "missing_scope")
	rec = do("PUT", "/api/v1/settings/oidc", settings, true, session, "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "fake-client-secret") || decode(t, rec)["client_secret_set"] != true {
		t.Fatalf("update settings: %d %s", rec.Code, rec.Body)
	}
	rec = do("GET", "/api/v1/settings/oidc", "", true, session, "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "fake-client-secret") ||
		decode(t, rec)["redirect_uri"] != "https://npme.example.test"+oidcCallbackPath {
		t.Fatalf("get settings: %d %s", rec.Code, rec.Body)
	}
	if m := decode(t, do("GET", "/api/v1/auth/oidc", "", true, "", "")); m["available"] != true || m["display_name"] != "Example IdP" {
		t.Fatalf("login info: %v", m)
	}
	if m := decode(t, do("GET", "/api/v1/auth/oidc", "", false, "", "")); m["available"] != false {
		t.Fatalf("login info on the admin port: %v", m)
	}

	// Without the admin request every OIDC operation is unavailable; the callback still answers 303.
	wantProblem(do("POST", "/api/v1/auth/oidc/login", `{"next":"/hosts"}`, false, "", ""), 409, "oidc_unavailable")
	wantProblem(do("POST", "/api/v1/auth/oidc/link", "", false, session, ""), 409, "oidc_unavailable")
	wantProblem(do("POST", "/api/v1/auth/oidc/totp", `{"totp_code":"123456"}`, false, "", "x"), 409, "oidc_unavailable")
	rec = f.do("POST", "/api/v1/auth/oidc/login", `{"next":"/hosts"}`, map[string]string{"X-Test-Admin": "1"}, "")
	wantProblem(rec, 403, "csrf_header_missing")

	// Login without a link.
	authURL, flow := begin("/api/v1/auth/oidc/login", `{"next":"/hosts"}`, "")
	if rec := callback(authURL, flow, false); location(rec) != "/login?oidc_error=oidc_unavailable" {
		t.Fatalf("callback without admin request: %s", location(rec))
	}
	rec = callback(authURL, flow, true)
	if location(rec) != "/login?oidc_error=oidc_not_linked" || cookieOf(rec, sessionCookie) != nil {
		t.Fatalf("unlinked: %s %v", location(rec), rec.Header())
	}
	if c := cookieOf(rec, oidcCookie); c == nil || c.MaxAge >= 0 {
		t.Fatalf("flow cookie not cleared: %v", c)
	}

	// A link flow ends with the session that started it (logout, reset-admin).
	other := f.sessionCookie(t)
	authURL, flow = begin("/api/v1/auth/oidc/link", "", other)
	sess, err := f.deps.Sessions.Lookup(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.deps.Sessions.Revoke(ctx, sess.ID); err != nil {
		t.Fatal(err)
	}
	if rec := callback(authURL, flow, true); location(rec) != "/account?oidc_error=oidc_state_invalid" {
		t.Fatalf("link after the session ended: %s", location(rec))
	}

	// Link through the session, then sign in.
	authURL, flow = begin("/api/v1/auth/oidc/link", "", session)
	if rec := callback(authURL, flow, true); location(rec) != "/account?oidc=linked" {
		t.Fatalf("link: %s", location(rec))
	}
	if rec := do("GET", "/api/v1/auth/oidc/links", "", false, session, ""); rec.Code != 200 || len(decode(t, rec)["links"].([]any)) != 1 {
		t.Fatalf("links: %d %s", rec.Code, rec.Body)
	}
	authURL, flow = begin("/api/v1/auth/oidc/login", `{"next":"/hosts"}`, "")
	rec = callback(authURL, flow, true)
	if location(rec) != "/hosts" || cookieOf(rec, sessionCookie) == nil {
		t.Fatalf("login: %s %v", location(rec), rec.Header())
	}
	authURL, flow = begin("/api/v1/auth/oidc/login", `{"next":"//evil.example.com"}`, "")
	if rec := callback(authURL, flow, true); location(rec) != "/" {
		t.Fatalf("foreign next: %s", location(rec))
	}

	// With TOTP: the callback holds the login and keeps next (G4).
	secret, _, err := f.deps.TOTP.BeginEnroll(ctx, f.userID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(secret, time.Now())
	if err := f.deps.TOTP.ConfirmEnroll(ctx, f.userID, code); err != nil {
		t.Fatal(err)
	}
	totpLogin := func() string {
		t.Helper()
		authURL, flow := begin("/api/v1/auth/oidc/login", `{"next":"/hosts"}`, "")
		rec := callback(authURL, flow, true)
		hold := cookieOf(rec, oidcCookie)
		if location(rec) != "/login?step=oidc_totp&next="+url.QueryEscape("/hosts") || cookieOf(rec, sessionCookie) != nil ||
			hold == nil || hold.Value == "" {
			t.Fatalf("totp step: %s %v", location(rec), rec.Header())
		}
		return hold.Value
	}
	key := limitKey("192.0.2.1")
	f.deps.Limiter.Reset(key)
	hold := totpLogin()
	wantProblem(do("POST", "/api/v1/auth/oidc/totp", `{"totp_code":"000000"}`, true, "", hold), 401, "totp_invalid")
	for range 4 { // the wrong code counted: with 4 more failures the address is blocked
		done, _, ok := f.deps.Limiter.Reserve(key)
		if !ok {
			t.Fatal("limiter full too early")
		}
		done(true)
	}
	wantProblem(do("POST", "/api/v1/auth/oidc/totp", `{"totp_code":"000000"}`, true, "", hold), 429, "too_many_attempts")
	f.deps.Limiter.Reset(key)
	// After a wrong code the same pending login takes the right one.
	next, _ := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	rec = do("POST", "/api/v1/auth/oidc/totp", `{"totp_code":"`+next+`"}`, true, "", hold)
	if rec.Code != 200 || cookieOf(rec, sessionCookie) == nil {
		t.Fatalf("totp: %d %s", rec.Code, rec.Body)
	}
	wantProblem(do("POST", "/api/v1/auth/oidc/totp", `{"totp_code":"`+next+`"}`, true, "", hold), 401, "oidc_state_invalid")
	// 5 wrong codes end the pending login.
	f.deps.Limiter.Reset(key)
	hold = totpLogin()
	for range 5 {
		wantProblem(do("POST", "/api/v1/auth/oidc/totp", `{"totp_code":"000000"}`, true, "", hold), 401, "totp_invalid")
	}
	f.deps.Limiter.Reset(key)
	later, _ := totp.GenerateCode(secret, time.Now().Add(60*time.Second))
	wantProblem(do("POST", "/api/v1/auth/oidc/totp", `{"totp_code":"`+later+`"}`, true, "", hold), 401, "oidc_state_invalid")

	entries, err := f.deps.Audit.List(ctx, 200, nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.Details["method"] == "oidc" || strings.HasPrefix(e.Action, "auth.oidc") || e.Action == "settings.oidc_updated" {
			seen[e.Action+":"+asString(e.Details["reason"])] = true
		}
		if strings.Contains(asString(e.Details), "fake-client-secret") {
			t.Fatalf("secret in the audit log: %v", e.Details)
		}
	}
	for _, want := range []string{"auth.login_failed:not_linked", "auth.oidc_linked:", "auth.login:", "auth.login_failed:totp_failed", "settings.oidc_updated:"} {
		if !seen[want] {
			t.Errorf("audit %s missing: %v", want, seen)
		}
	}
	if strings.Contains(f.logs.String(), "fake-client-secret") || strings.Contains(f.logs.String(), "secret text of the IdP") {
		t.Fatal("secret or provider text in the log")
	}
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
