package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso/ssotest"
)

func TestOIDCOnlyLogin(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	idp := ssotest.New(t)
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	f.deps.SSO = sso.New(sso.Options{Store: f.deps.Store, Box: box, Client: idp.Client(), Now: f.deps.Now, Log: f.deps.Log})
	f.handler, _ = New(f.deps)
	session := f.sessionCookie(t)
	hdr := map[string]string{"X-NPME-Request": "1"}
	want := func(method, path, body string, status int, code string) {
		t.Helper()
		rec := f.do(method, path, body, hdr, session)
		if rec.Code != status || (code != "" && decode(t, rec)["code"] != code) {
			t.Fatalf("%s %s: %d %s, want %d %s", method, path, rec.Code, rec.Body, status, code)
		}
	}
	only := `{"enabled":true,"issuer":"` + idp.URL() + `","client_id":"npme-test","oidc_only":true,"required_groups":["admins"]}`
	want("PUT", "/api/v1/settings/oidc", only, http.StatusConflict, "oidc_not_linked")

	link, _, err := f.deps.SSO.AddLink(ctx, f.userID, sso.Result{Issuer: idp.URL(), Subject: "user-1"})
	if err != nil {
		t.Fatal(err)
	}
	want("PUT", "/api/v1/settings/oidc", only, http.StatusOK, "")
	if m := decode(t, f.do("GET", "/api/v1/auth/oidc", "", hdr, "")); m["oidc_only"] != true {
		t.Fatalf("login info: %v", m)
	}
	want("POST", "/api/v1/auth/login", `{"username":"admin","password":"correct horse battery"}`, http.StatusForbidden, "password_login_disabled")
	want("DELETE", "/api/v1/auth/oidc/links/"+link.ID+"?dry_run=true", "", http.StatusConflict, "oidc_not_linked")

	off := `{"enabled":true,"issuer":"` + idp.URL() + `","client_id":"npme-test"}`
	want("PUT", "/api/v1/settings/oidc", off, http.StatusOK, "")
	want("POST", "/api/v1/auth/login", `{"username":"admin","password":"correct horse battery"}`, http.StatusOK, "")
}
