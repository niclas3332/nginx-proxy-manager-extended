package api

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestNotificationEndpoints(t *testing.T) {
	f := newFixture(t)
	cookie, _, err := f.deps.Sessions.Create(context.Background(), f.userID, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	csrf := map[string]string{"X-NPME-Request": "1"}
	const secret = "fake-bot-token"
	var bodies []string
	call := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := f.do(method, path, body, csrf, cookie)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		bodies = append(bodies, rec.Body.String())
		if rec.Body.Len() == 0 {
			return nil
		}
		return decode(t, rec)
	}

	readTok := map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeNotificationsRead)}
	if rec := f.do("GET", "/api/v1/notifications/channels", "", readTok, ""); rec.Code != 200 {
		t.Fatalf("list with notifications:read: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("POST", "/api/v1/notifications/channels", `{"name":"x","type":"telegram"}`, readTok, ""); rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("create with notifications:read: %d %s", rec.Code, rec.Body)
	}

	m := call("POST", "/api/v1/notifications/channels",
		`{"name":"Phone","type":"telegram","config":{"chat_id":"-100123"},"secrets":{"bot_token":"123:`+secret+`"}}`, 201)
	ch := m["channel"].(map[string]any)
	id := ch["id"].(string)
	if sf, _ := ch["secret_fields"].([]any); len(sf) != 1 || sf[0] != "bot_token" {
		t.Fatalf("secret_fields %v", ch["secret_fields"])
	}
	call("GET", "/api/v1/notifications/channels", "", 200)
	call("GET", "/api/v1/notifications/channels/"+id, "", 200)
	call("PUT", "/api/v1/notifications/channels/"+id, `{"name":"Phone 2","type":"telegram","config":{"chat_id":"-100123"}}`, 200)

	m = call("POST", "/api/v1/notifications/channels",
		`{"name":"Hook","type":"webhook","config":{"format":"custom","template":"{{define \"a\"}}x{{end}}"},"secrets":{"url":"https://hooks.example.test/x"}}`, 422)
	if m["code"] != "invalid_template" {
		t.Fatalf("custom template with define: %v", m)
	}

	m = call("POST", "/api/v1/notifications/channels/"+id+"/test?dry_run=true", "", 200)
	if m["ok"] != true || m["dry_run"] != true {
		t.Fatalf("test dry run: %v", m)
	}
	if ev := call("GET", "/api/v1/notifications/events", "", 200)["events"].([]any); len(ev) != 0 {
		t.Fatalf("dry-run test stored events: %v", ev)
	}

	call("PUT", "/api/v1/settings/notifications?dry_run=true",
		`{"update_check":true,"history_days":60,"cert_expiry_days":14,"web_push_contact":""}`, 200)
	if m = call("GET", "/api/v1/settings/notifications", "", 200); m["history_days"] != 30.0 {
		t.Fatalf("settings after dry run: %v", m)
	}
	call("PUT", "/api/v1/settings/notifications",
		`{"update_check":true,"history_days":0,"cert_expiry_days":14,"web_push_contact":""}`, 422)

	m = call("POST", "/api/v1/notifications/rules",
		`{"name":"All","event_types":["*"],"channel_ids":["`+id+`"],"repeat_minutes":1440}`, 201)
	ruleID := m["rule"].(map[string]any)["id"].(string)
	if m = call("DELETE", "/api/v1/notifications/channels/"+id, "", 409); m["code"] != "in_use" {
		t.Fatalf("delete used channel: %v", m)
	}
	writeTok := map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeNotificationsWrite)}
	if rec := f.do("DELETE", "/api/v1/notifications/rules/"+ruleID, "", writeTok, ""); rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("delete rule with notifications:write: %d %s", rec.Code, rec.Body)
	}
	call("DELETE", "/api/v1/notifications/rules/"+ruleID+"?dry_run=true", "", 200)
	call("GET", "/api/v1/notifications/rules/"+ruleID, "", 200)

	types := call("GET", "/api/v1/notifications/event-types", "", 200)["event_types"].([]any)
	var ids []string
	for _, x := range types {
		ids = append(ids, x.(map[string]any)["id"].(string))
	}
	if len(ids) != 12 || slices.Contains(ids, "notify.test") {
		t.Fatalf("event types %v", ids)
	}

	bodies = append(bodies, f.do("GET", "/api/v1/audit?limit=500", "", nil, cookie).Body.String(), f.logs.String())
	for _, b := range bodies {
		if strings.Contains(b, secret) {
			t.Fatalf("secret leaked: %s", b)
		}
	}
}

func TestWebPushSubscription(t *testing.T) {
	f := newFixture(t)
	cookie, _, err := f.deps.Sessions.Create(context.Background(), f.userID, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	csrf := map[string]string{"X-NPME-Request": "1"}
	rec := f.do("POST", "/api/v1/notifications/channels", `{"name":"Browsers","type":"webpush"}`, csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("create webpush channel: %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec)["channel"].(map[string]any)["id"].(string)
	path := "/api/v1/notifications/channels/" + id + "/push-subscriptions"

	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	sub := func(p256dh []byte) string {
		return `{"endpoint":"https://push.example.test/send/secret-path-123","keys":{"p256dh":"` + b64(p256dh) +
			`","auth":"` + b64(make([]byte, 16)) + `"}}`
	}
	viaAdmin := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req = req.WithContext(WithAdminRequest(req.Context(), "npme.example.test", "https://npme.example.test"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-NPME-Request", "1")
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		return rec
	}

	pub := key.PublicKey().Bytes()
	if rec := f.do("POST", path, sub(pub), csrf, cookie); rec.Code != 409 || decode(t, rec)["code"] != "web_push_unavailable" {
		t.Fatalf("without the admin host: %d %s", rec.Code, rec.Body)
	}
	rec = viaAdmin(sub(pub))
	if rec.Code != 201 || strings.Contains(rec.Body.String(), "secret-path-123") {
		t.Fatalf("through the admin host: %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	if m["endpoint_host"] != "push.example.test" {
		t.Fatalf("endpoint_host %v", m["endpoint_host"])
	}
	subID := m["id"].(string)
	if rec := viaAdmin(sub(pub[:64])); rec.Code != 422 {
		t.Fatalf("64-byte p256dh: %d %s", rec.Code, rec.Body)
	}
	writeTok := map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeNotificationsWrite)}
	if rec := f.do("POST", path, sub(pub), writeTok, ""); rec.Code != 403 || decode(t, rec)["code"] != "session_required" {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("DELETE", path+"/"+subID, "", writeTok, ""); rec.Code != 204 {
		t.Fatalf("delete with token: %d %s", rec.Code, rec.Body)
	}
}
