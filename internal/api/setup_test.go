package api

import (
	"context"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

const testPassword = "correct horse battery"

func claimBody(code, user, pw string) string {
	return `{"code":"` + code + `","username":"` + user + `","password":"` + pw + `"}`
}

// sessionCookieOf returns the __Host-npme_session cookie value set by rec.
func sessionCookieOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			return c.Value
		}
	}
	t.Fatalf("no %s cookie: %v", sessionCookie, rec.Header())
	return ""
}

func TestClaimThenLogin(t *testing.T) {
	f := newFixtureWith(t, false)
	code, err := f.deps.Setup.RotateCode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.do("GET", "/api/v1/setup/status", "", nil, ""); decode(t, rec)["claimed"] != false {
		t.Fatalf("status before claim: %s", rec.Body)
	}
	rec := f.do("POST", "/api/v1/setup/claim", claimBody(code, "Admin", testPassword), reqHdr(), "")
	if rec.Code != 201 {
		t.Fatalf("claim: %d %s", rec.Code, rec.Body)
	}
	if decode(t, rec)["username"] != "admin" {
		t.Fatalf("body %s", rec.Body)
	}
	setCookie := rec.Header().Get("Set-Cookie")
	for _, want := range []string{"npme_session=", "Secure", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=604800"} {
		if !strings.Contains(setCookie, want) {
			t.Fatalf("Set-Cookie %q lacks %q", setCookie, want)
		}
	}
	cookie := sessionCookieOf(t, rec)

	rec = f.do("GET", "/api/v1/auth/me", "", nil, cookie)
	if rec.Code != 200 || decode(t, rec)["kind"] != "session" {
		t.Fatalf("me: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("GET", "/api/v1/setup/status", "", nil, ""); decode(t, rec)["claimed"] != true {
		t.Fatalf("status after claim: %s", rec.Body)
	}

	rec = f.do("POST", "/api/v1/setup/claim", claimBody(code, "other", testPassword), reqHdr(), "")
	if rec.Code != 409 || decode(t, rec)["code"] != "already_claimed" {
		t.Fatalf("second claim: %d %s", rec.Code, rec.Body)
	}
}

func TestClaimWrongCodeRateLimited(t *testing.T) {
	f := newFixtureWith(t, false)
	if _, err := f.deps.Setup.RotateCode(context.Background()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		rec := f.do("POST", "/api/v1/setup/claim", claimBody("AAAA-AAAA-AAAA", "admin", testPassword), reqHdr(), "")
		if rec.Code != 401 || decode(t, rec)["code"] != "invalid_setup_code" {
			t.Fatalf("attempt %d: %d %s", i+1, rec.Code, rec.Body)
		}
	}
	rec := f.do("POST", "/api/v1/setup/claim", claimBody("AAAA-AAAA-AAAA", "admin", testPassword), reqHdr(), "")
	if rec.Code != 429 || decode(t, rec)["code"] != "too_many_attempts" {
		t.Fatalf("6th attempt: %d %s", rec.Code, rec.Body)
	}
	secs, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	if err != nil || secs < 1 {
		t.Fatalf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
}
