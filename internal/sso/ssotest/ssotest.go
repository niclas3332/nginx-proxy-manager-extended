// Package ssotest is a fake OpenID Connect provider on an httptest TLS server for the tests of sso and api:
// discovery, a JWKS with one RSA key and a token endpoint that checks PKCE and returns a signed ID token.
package ssotest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// IdP is the fake provider. Set Issuer to make discovery report another issuer; set Claims to change the claims
// of the next ID tokens.
type IdP struct {
	Server *httptest.Server

	mu     sync.Mutex
	issuer string
	claims func(c map[string]any)
	key    *rsa.PrivateKey
	codes  map[string]authz
}

type authz struct {
	challenge, nonce, clientID, redirectURI, subject string
}

// New starts the provider; it stops with the test.
func New(t testing.TB) *IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &IdP{key: key, codes: map[string]authz{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /jwks", p.jwks)
	mux.HandleFunc("POST /token", p.token)
	p.Server = httptest.NewTLSServer(mux)
	t.Cleanup(p.Server.Close)
	p.issuer = p.Server.URL
	return p
}

// URL is the issuer URL of the provider.
func (p *IdP) URL() string { return p.Server.URL }

// Client trusts the provider's certificate.
func (p *IdP) Client() *http.Client { return p.Server.Client() }

// SetIssuer changes the issuer that discovery and the ID tokens report.
func (p *IdP) SetIssuer(iss string) {
	p.mu.Lock()
	p.issuer = iss
	p.mu.Unlock()
}

// SetClaims sets a function that changes the claims of the next ID tokens (nil: none).
func (p *IdP) SetClaims(fn func(c map[string]any)) {
	p.mu.Lock()
	p.claims = fn
	p.mu.Unlock()
}

// Authorize plays the browser at the provider: it reads the authorization URL, issues a code for subject and returns
// the query of the redirect back (code, state, iss).
func (p *IdP) Authorize(t testing.TB, authURL, subject string) url.Values {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("response_type") != "code" {
		t.Fatalf("authorization request without PKCE S256 or code: %s", authURL)
	}
	code := rand.Text()
	p.mu.Lock()
	p.codes[code] = authz{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), clientID: q.Get("client_id"),
		redirectURI: q.Get("redirect_uri"), subject: subject}
	iss := p.issuer
	p.mu.Unlock()
	return url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {iss}}
}

func (p *IdP) discovery(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	iss := p.issuer
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": iss, "authorization_endpoint": p.Server.URL + "/authorize", "token_endpoint": p.Server.URL + "/token",
		"jwks_uri": p.Server.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
	})
}

func (p *IdP) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &p.key.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig"}}})
}

func (p *IdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	clientID := r.PostForm.Get("client_id")
	if id, _, ok := r.BasicAuth(); ok {
		clientID, _ = url.QueryUnescape(id)
	}
	p.mu.Lock()
	a, ok := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	iss, change := p.issuer, p.claims
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != a.challenge || clientID != a.clientID ||
		r.PostForm.Get("redirect_uri") != a.redirectURI || r.PostForm.Get("grant_type") != "authorization_code" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "secret text of the IdP"})
		return
	}
	now := time.Now()
	claims := map[string]any{"iss": iss, "sub": a.subject, "aud": a.clientID, "exp": now.Add(5 * time.Minute).Unix(),
		"iat": now.Unix(), "nonce": a.nonce, "preferred_username": "octo", "email": "octo@example.test"}
	if change != nil {
		change(claims)
	}
	payload, _ := json.Marshal(claims)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: p.key, KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	jws, err := signer.Sign(payload)
	var raw string
	if err == nil {
		raw, err = jws.CompactSerialize()
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": "fake-access-token", "token_type": "Bearer",
		"expires_in": 300, "id_token": raw})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
