package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

const loginHeader = "X-NPME-Request"

// reqHdr returns the X-NPME-Request header that every state-changing browser request needs, also login and claim.
func reqHdr() map[string]string { return map[string]string{loginHeader: "1"} }

func TestPublicLoginNeedsRequestHeader(t *testing.T) {
	f := newFixture(t)
	rec := f.do("POST", "/api/v1/auth/login", loginBody("admin", testPassword, ""), nil, "")
	if rec.Code != 403 || decode(t, rec)["code"] != "csrf_header_missing" {
		t.Fatalf("without header: %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("cookie set without header: %v", rec.Header())
	}
	// Rejected requests reserve no login attempt: after five wrong passwords without the header (five counted
	// failures would block the address) the right password with the header still logs in.
	for i := 0; i < 5; i++ {
		if rec := f.do("POST", "/api/v1/auth/login", loginBody("admin", "wrong password!!", ""), nil, ""); rec.Code != 403 {
			t.Fatalf("wrong password without header: %d %s", rec.Code, rec.Body)
		}
	}
	rec = f.do("POST", "/api/v1/auth/login", loginBody("admin", testPassword, ""), reqHdr(), "")
	if rec.Code != 200 {
		t.Fatalf("with header: %d %s", rec.Code, rec.Body)
	}
	for _, path := range []string{"/api/v1/setup/claim", "/api/v1/auth/passkey-login/options", "/api/v1/auth/passkey-login"} {
		if rec := f.do("POST", path, "{}", nil, ""); rec.Code != 403 || decode(t, rec)["code"] != "csrf_header_missing" {
			t.Fatalf("%s without header: %d %s", path, rec.Code, rec.Body)
		}
	}
}

func loginBody(user, pw, code string) string {
	body := `{"username":"` + user + `","password":"` + pw + `"`
	if code != "" {
		body += `,"totp_code":"` + code + `"`
	}
	return body + "}"
}

func TestLoginUnknownUserSameAsWrongPassword(t *testing.T) {
	f := newFixture(t)
	unknown := f.do("POST", "/api/v1/auth/login", loginBody("nobody", testPassword, ""), reqHdr(), "")
	wrong := f.do("POST", "/api/v1/auth/login", loginBody("admin", "wrong password!!", ""), reqHdr(), "")
	if unknown.Code != 401 || wrong.Code != 401 {
		t.Fatalf("status %d / %d", unknown.Code, wrong.Code)
	}
	a, b := decode(t, unknown), decode(t, wrong)
	if a["code"] != "invalid_credentials" {
		t.Fatalf("code %v", a["code"])
	}
	delete(a, "instance")
	delete(b, "instance")
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("bodies differ:\n%s\n%s", ja, jb)
	}
}

func TestLoginRejectsEmptyUsername(t *testing.T) {
	f := newFixture(t)
	rec := f.do("POST", "/api/v1/auth/login", loginBody("   ", testPassword, ""), reqHdr(), "")
	if rec.Code != 422 || decode(t, rec)["code"] != "invalid_username" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestLoginWithTOTP(t *testing.T) {
	f := newFixture(t)
	login := f.do("POST", "/api/v1/auth/login", loginBody("admin", testPassword, ""), reqHdr(), "")
	if login.Code != 200 {
		t.Fatalf("login: %d %s", login.Code, login.Body)
	}
	cookie := sessionCookieOf(t, login)
	hdr := map[string]string{loginHeader: "1"}

	rec := f.do("POST", "/api/v1/auth/totp/enroll", "", hdr, cookie)
	if rec.Code != 200 {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	secret, _ := decode(t, rec)["secret"].(string)
	if secret == "" || !strings.HasPrefix(decode(t, rec)["otpauth_url"].(string), "otpauth://") {
		t.Fatalf("enroll body %s", rec.Body)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec = f.do("POST", "/api/v1/auth/totp/confirm", `{"code":"`+code+`"}`, hdr, cookie)
	if rec.Code != 204 {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
	if me := decode(t, f.do("GET", "/api/v1/auth/me", "", nil, cookie)); me["totp_enabled"] != true {
		t.Fatalf("me: %v", me)
	}

	rec = f.do("POST", "/api/v1/auth/login", loginBody("admin", testPassword, ""), reqHdr(), "")
	if rec.Code != 401 || decode(t, rec)["code"] != "totp_required" {
		t.Fatalf("without code: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("POST", "/api/v1/auth/login", loginBody("admin", testPassword, "000000"), reqHdr(), "")
	if rec.Code != 401 || decode(t, rec)["code"] != "totp_invalid" {
		t.Fatalf("wrong code: %d %s", rec.Code, rec.Body)
	}
	next, err := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	rec = f.do("POST", "/api/v1/auth/login", loginBody("admin", testPassword, next), reqHdr(), "")
	if rec.Code != 200 {
		t.Fatalf("with code: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("POST", "/api/v1/auth/login", loginBody("admin", testPassword, next), reqHdr(), "")
	if rec.Code != 401 || decode(t, rec)["code"] != "totp_invalid" {
		t.Fatalf("replayed code: %d %s", rec.Code, rec.Body)
	}
}

func TestLogoutClearsCookieAndRevokesSession(t *testing.T) {
	f := newFixture(t)
	cookie := sessionCookieOf(t, f.do("POST", "/api/v1/auth/login", loginBody("admin", testPassword, ""), reqHdr(), ""))
	rec := f.do("POST", "/api/v1/auth/logout", "", map[string]string{loginHeader: "1"}, cookie)
	if rec.Code != 204 || !strings.Contains(rec.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("logout: %d %v", rec.Code, rec.Header())
	}
	if rec := f.do("GET", "/api/v1/auth/me", "", nil, cookie); rec.Code != 401 {
		t.Fatalf("me after logout: %d", rec.Code)
	}
}

func TestTOTPEndpointsRejectTokens(t *testing.T) {
	f := newFixture(t)
	admin := authz.SessionPrincipal(f.userID, "admin")
	plain, _, err := f.deps.Tokens.Create(context.Background(), admin, "full", admin.Grants, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := f.do("POST", "/api/v1/auth/totp/enroll", "", map[string]string{"Authorization": "Bearer " + plain}, "")
	if rec.Code != 403 || decode(t, rec)["code"] != "session_required" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	me := f.do("GET", "/api/v1/auth/me", "", map[string]string{"Authorization": "Bearer " + plain}, "")
	m := decode(t, me)
	if me.Code != 200 || m["kind"] != "token" || m["label"] != "full" || m["username"] != nil {
		t.Fatalf("me with token: %d %s", me.Code, me.Body)
	}
}

func TestAuditEntriesWritten(t *testing.T) {
	f := newFixtureWith(t, false)
	ctx := context.Background()
	code, err := f.deps.Setup.RotateCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const pw = "very-secret-password-1"
	if rec := f.do("POST", "/api/v1/setup/claim", claimBody(code, "admin", pw), reqHdr(), ""); rec.Code != 201 {
		t.Fatalf("claim: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("POST", "/api/v1/auth/login", loginBody("admin", "not the password", ""), reqHdr(), ""); rec.Code != 401 {
		t.Fatalf("failed login: %d", rec.Code)
	}
	if rec := f.do("POST", "/api/v1/auth/login", loginBody("admin", pw, ""), reqHdr(), ""); rec.Code != 200 {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	entries, err := f.deps.Audit.List(ctx, 100, nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Action] = true
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), pw) || strings.Contains(string(raw), code) {
			t.Fatalf("audit entry contains a secret: %s", raw)
		}
	}
	for _, want := range []string{"setup.claimed", "auth.login_failed", "auth.login"} {
		if !seen[want] {
			t.Errorf("no %s entry; have %v", want, seen)
		}
	}
}

func TestParallelWrongPasswordsLimited(t *testing.T) {
	f := newFixture(t)
	codes := make(chan int, 20)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- f.do("POST", "/api/v1/auth/login", loginBody("admin", "wrong password!!", ""), reqHdr(), "").Code
		}()
	}
	wg.Wait()
	close(codes)
	count := map[int]int{}
	for c := range codes {
		count[c]++
	}
	if count[401] > 5 || count[401]+count[429] != 20 {
		t.Fatalf("status counts %v, want at most five 401 and the rest 429", count)
	}
}

func TestTOTPCodeGuessingRateLimitedPerIP(t *testing.T) {
	f := newFixture(t)
	cookie := sessionCookieOf(t, f.do("POST", "/api/v1/auth/login", loginBody("admin", testPassword, ""), reqHdr(), ""))
	hdr := map[string]string{loginHeader: "1"}
	rec := f.do("POST", "/api/v1/auth/totp/enroll", "", hdr, cookie)
	secret, _ := decode(t, rec)["secret"].(string)
	code, _ := totp.GenerateCode(secret, time.Now())
	if rec := f.do("POST", "/api/v1/auth/totp/confirm", `{"code":"`+code+`"}`, hdr, cookie); rec.Code != 204 {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}

	from := func(addr, path, body string, withCookie bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(loginHeader, "1")
		req.RemoteAddr = addr
		if withCookie {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		return rec
	}
	for i := 0; i < 5; i++ {
		rec := from("198.51.100.1:1000", "/api/v1/auth/totp/disable", `{"code":"000000"}`, true)
		if rec.Code != 422 || decode(t, rec)["code"] != "totp_invalid" {
			t.Fatalf("attempt %d: %d %s", i+1, rec.Code, rec.Body)
		}
	}
	rec = from("198.51.100.1:1000", "/api/v1/auth/totp/disable", `{"code":"000000"}`, true)
	if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("6th disable from A: %d %s", rec.Code, rec.Body)
	}
	rec = from("203.0.113.7:2000", "/api/v1/auth/login", loginBody("admin", "wrong password!!", ""), false)
	if rec.Code != 401 || decode(t, rec)["code"] != "invalid_credentials" {
		t.Fatalf("login from B: %d %s", rec.Code, rec.Body)
	}
}

func TestChangePassword(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := sessionCookieOf(t, f.do("POST", "/api/v1/auth/login", loginBody("admin", testPassword, ""), reqHdr(), ""))
	other := f.sessionCookie(t)
	hdr := map[string]string{loginHeader: "1"}
	const newPW = "a brand new passphrase"
	body := func(current, next string) string {
		return `{"current_password":"` + current + `","new_password":"` + next + `"}`
	}

	rec := f.do("POST", "/api/v1/auth/password", body("wrong password!!", newPW), hdr, cookie)
	if rec.Code != 403 || decode(t, rec)["code"] != "wrong_password" {
		t.Fatalf("wrong current: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("POST", "/api/v1/auth/password", body(testPassword, "short"), hdr, cookie)
	if rec.Code != 422 || decode(t, rec)["code"] != "password_too_short" {
		t.Fatalf("short: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("POST", "/api/v1/auth/password", body(testPassword, newPW), hdr, cookie)
	if rec.Code != 200 {
		t.Fatalf("change: %d %s", rec.Code, rec.Body)
	}
	fresh := sessionCookieOf(t, rec)
	for name, c := range map[string]string{"old": cookie, "other": other} {
		if rec := f.do("GET", "/api/v1/auth/me", "", nil, c); rec.Code != 401 {
			t.Fatalf("%s session after change: %d", name, rec.Code)
		}
	}
	if rec := f.do("GET", "/api/v1/auth/me", "", nil, fresh); rec.Code != 200 {
		t.Fatalf("new session: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("POST", "/api/v1/auth/login", loginBody("admin", newPW, ""), reqHdr(), ""); rec.Code != 200 {
		t.Fatalf("login with new password: %d %s", rec.Code, rec.Body)
	}

	entries, err := f.deps.Audit.List(ctx, 100, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		found = found || e.Action == "auth.password_changed"
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), testPassword) || strings.Contains(string(raw), newPW) {
			t.Fatalf("audit entry contains a password: %s", raw)
		}
	}
	if !found {
		t.Fatal("no auth.password_changed entry")
	}

	admin := authz.SessionPrincipal(f.userID, "admin")
	plain, _, err := f.deps.Tokens.Create(ctx, admin, "full", admin.Grants, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec = f.do("POST", "/api/v1/auth/password", body(newPW, testPassword), map[string]string{"Authorization": "Bearer " + plain}, "")
	if rec.Code != 403 || decode(t, rec)["code"] != "session_required" {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
}

type recordingPublisher struct {
	mu        sync.Mutex
	published []events.Event
	resolved  [][2]string
}

func (r *recordingPublisher) Publish(e events.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.published = append(r.published, e)
}

func (r *recordingPublisher) Resolve(typ, key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resolved = append(r.resolved, [2]string{typ, key})
}

func (r *recordingPublisher) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.published)
}

func TestLoginNewIPEvent(t *testing.T) {
	pub := &recordingPublisher{}
	f := newFixtureEvents(t, true, pub)
	login := func(addr string) {
		t.Helper()
		rec := f.doFrom(addr, "POST", "/api/v1/auth/login", loginBody("admin", testPassword, ""), reqHdr(), "")
		if rec.Code != 200 {
			t.Fatalf("login from %s: %d %s", addr, rec.Code, rec.Body)
		}
	}
	login("192.0.2.10:1234")
	if n := pub.count(); n != 0 {
		t.Fatalf("first login published %d events", n)
	}
	login("198.51.100.7:1234")
	if n := pub.count(); n != 1 {
		t.Fatalf("login from a new address published %d events, want 1", n)
	}
	e := pub.published[0]
	if e.Type != events.LoginNewIP || e.Fields["ip"] != "198.51.100.7" || e.Fields["method"] != "password" {
		t.Fatalf("event = %+v", e)
	}
	login("198.51.100.7:4321")
	if n := pub.count(); n != 1 {
		t.Fatalf("repeated login published again: %d events", n)
	}
}
