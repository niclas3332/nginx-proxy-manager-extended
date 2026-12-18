package npmimport

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

// Limits of the NPM API reader (Ruling 21).
const (
	apiOpenTimeout    = 5 * time.Minute  // the whole open
	apiRequestTimeout = 30 * time.Second // one request
	maxAPIBody        = 32 << 20         // JSON bodies
	maxAPIZipBytes    = 1 << 20          // a certificate download
	maxAPIZipEntries  = 100
)

// APIConn is the address and login of an NPM admin interface. Password and TOTPCode are used for one call only.
type APIConn struct{ URL, Email, Password, TOTPCode string }

var (
	ErrAPIUnreachable = errors.New("npm api unreachable")
	ErrAPILogin       = errors.New("npm api login failed")
	ErrAPI2FA         = errors.New("npm api needs a 2FA code")
)

// apiErr is an error whose text is already free of the login secrets.
type apiErr struct {
	kind error
	msg  string
}

func (e *apiErr) Error() string { return e.msg }
func (e *apiErr) Unwrap() error { return e.kind }

func unreachable(format string, a ...any) error {
	return &apiErr{ErrAPIUnreachable, ErrAPIUnreachable.Error() + ": " + fmt.Sprintf(format, a...)}
}

// newAPIClient returns the client of OpenAPI: no environment proxies, standard TLS verification, no redirects.
func newAPIClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &http.Client{Transport: tr, Timeout: apiRequestTimeout}
}

// apiClient talks to one NPM. token is set after the login.
type apiClient struct {
	hc    *http.Client
	base  string
	token string
}

// parseAPIURL accepts http(s)://host[:port][/prefix] without user info, query or fragment.
func parseAPIURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", unreachable("the URL must look like http://host:81")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", unreachable("the URL must not contain a user name, query or fragment")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

// do sends one request and returns status and body (at most maxAPIBody). A redirect is returned as it is.
func (c *apiClient) do(ctx context.Context, method, p string, body any, limit int64) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+p, rd)
	if err != nil {
		return 0, nil, unreachable("the URL is not usable")
	}
	req.Header.Set("User-Agent", "npme/"+version.Version)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, unreachable("%v", ctx.Err())
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is not repeated
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return 0, nil, unreachable("no answer within %d seconds", int(apiRequestTimeout/time.Second))
		}
		if tlsUntrusted(err) {
			return 0, nil, unreachable("the NPM URL's certificate is not trusted (%v); use http:// on the local network or a certificate npme trusts", err)
		}
		return 0, nil, unreachable("%v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return 0, nil, unreachable("reading the answer failed")
	}
	if int64(len(b)) > limit {
		return 0, nil, unreachable("the answer is larger than %d MiB", limit>>20)
	}
	return resp.StatusCode, b, nil
}

// getJSON decodes a 200 JSON answer into dst.
func (c *apiClient) getJSON(ctx context.Context, p string, dst any) error {
	status, b, err := c.do(ctx, http.MethodGet, p, nil, maxAPIBody)
	if err != nil {
		return err
	}
	if status >= 300 && status < 400 {
		return unreachable("%s answered with a redirect: use the address of the NPM admin interface, usually port 81", p)
	}
	if status != http.StatusOK {
		return unreachable("%s answered with HTTP %d", p, status)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return unreachable("%s did not answer with JSON", p)
	}
	return nil
}

type tokenAnswer struct {
	Token          string `json:"token"`
	Requires2FA    bool   `json:"requires_2fa"`
	ChallengeToken string `json:"challenge_token"`
}

// login returns the bearer token (Ruling 21). NPM has no call to revoke a token, and its POST /api/tokens schema
// (additionalProperties false) has no expiry field, so the token keeps NPM's default lifetime of one day; npme only
// drops it from memory after the read (P18 ruling, documented in the README).
func (c *apiClient) login(ctx context.Context, conn APIConn) (string, error) {
	post := func(p string, body any) (tokenAnswer, error) {
		status, b, err := c.do(ctx, http.MethodPost, p, body, maxAPIBody)
		if err != nil {
			return tokenAnswer{}, err
		}
		switch {
		case status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden:
			return tokenAnswer{}, &apiErr{ErrAPILogin, ErrAPILogin.Error() + ": NPM rejected the login"}
		case status >= 300 && status < 400:
			return tokenAnswer{}, unreachable("%s answered with a redirect: use the address of the NPM admin interface, usually port 81", p)
		case status != http.StatusOK:
			return tokenAnswer{}, unreachable("%s answered with HTTP %d", p, status)
		}
		var ans tokenAnswer
		if err := json.Unmarshal(b, &ans); err != nil {
			return tokenAnswer{}, unreachable("%s did not answer with JSON", p)
		}
		return ans, nil
	}
	ans, err := post("/api/tokens", map[string]string{"identity": conn.Email, "secret": conn.Password})
	if err != nil {
		return "", err
	}
	if ans.Requires2FA {
		if conn.TOTPCode == "" {
			return "", &apiErr{ErrAPI2FA, ErrAPI2FA.Error()}
		}
		if ans2, err := post("/api/tokens/2fa", map[string]string{"challenge_token": ans.ChallengeToken, "code": conn.TOTPCode}); err != nil {
			if errors.Is(err, ErrAPILogin) {
				return "", &apiErr{ErrAPILogin, ErrAPILogin.Error() + ": NPM rejected the 2FA code"}
			}
			return "", err
		} else {
			ans = ans2
		}
	}
	if ans.Token == "" {
		return "", &apiErr{ErrAPILogin, ErrAPILogin.Error() + ": NPM returned no token"}
	}
	return ans.Token, nil
}

// apiList reads a JSON list of objects.
func (c *apiClient) list(ctx context.Context, p string) ([]row, error) {
	var out []row
	if err := c.getJSON(ctx, p, &out); err != nil {
		return nil, err
	}
	return out, nil
}

var apiPEMName = regexp.MustCompile(`^(cert|chain|fullchain|privkey)(\d*)\.pem$`)

// readCertZip returns the fullchain and privkey of an NPM certificate download. Entry names are only matched,
// never used as paths; the highest number wins when a part exists several times.
func readCertZip(b []byte) (PEMPair, bool) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return PEMPair{}, false
	}
	if len(zr.File) > maxAPIZipEntries {
		return PEMPair{}, false
	}
	type part struct {
		n    int
		data string
	}
	var chain, key *part
	for _, f := range zr.File {
		m := apiPEMName.FindStringSubmatch(path.Base(strings.ReplaceAll(f.Name, `\`, "/")))
		if m == nil || (m[1] != "fullchain" && m[1] != "privkey") || !f.Mode().IsRegular() || f.UncompressedSize64 > maxPEMFileBytes {
			continue
		}
		n, _ := strconv.Atoi(m[2])
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxPEMFileBytes+1))
		rc.Close()
		if err != nil || len(data) > maxPEMFileBytes {
			continue
		}
		dst := &chain
		if m[1] == "privkey" {
			dst = &key
		}
		if *dst == nil || n > (*dst).n {
			*dst = &part{n, string(data)}
		}
	}
	if chain == nil || key == nil {
		return PEMPair{}, false
	}
	return PEMPair{Chain: chain.data, Key: key.data}, true
}

// ReadAPI reads the configuration of a running NPM through its HTTP API (Ruling 21). The login secrets are used
// for this call only and never appear in an error. A certificate whose download fails is left out of Files.
func ReadAPI(ctx context.Context, hc *http.Client, conn APIConn) (snap Snapshot, files Files, err error) {
	defer func() {
		if err != nil {
			err = scrubAPIErr(err, conn.Password, conn.TOTPCode)
		}
	}()
	base, err := parseAPIURL(conn.URL)
	if err != nil {
		return Snapshot{}, Files{}, err
	}
	if hc == nil {
		hc = newAPIClient()
	}
	cc := *hc // never follow a redirect, whatever the caller's client does
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if cc.Timeout == 0 || cc.Timeout > apiRequestTimeout {
		cc.Timeout = apiRequestTimeout
	}
	c := &apiClient{hc: &cc, base: base}

	var info struct {
		Version struct {
			Major int `json:"major"`
		} `json:"version"`
	}
	if err := c.getJSON(ctx, "/api/", &info); err != nil {
		return Snapshot{}, Files{}, err
	}
	if info.Version.Major != 2 {
		return Snapshot{}, Files{}, unreachable("this is not Nginx Proxy Manager 2 (use the address of the admin interface, usually port 81)")
	}
	if c.token, err = c.login(ctx, conn); err != nil {
		return Snapshot{}, Files{}, err
	}

	tables := map[string][]row{}
	for table, p := range map[string]string{
		"proxy_host": "/api/nginx/proxy-hosts", "redirection_host": "/api/nginx/redirection-hosts", "dead_host": "/api/nginx/dead-hosts",
		"stream": "/api/nginx/streams", "access_list": "/api/nginx/access-lists?expand=items,clients", "certificate": "/api/nginx/certificates",
	} {
		rows, err := c.list(ctx, p)
		if err != nil {
			return Snapshot{}, Files{}, err
		}
		tables[table] = rows
	}
	for _, al := range tables["access_list"] {
		id := al["id"]
		var items, clients []row
		if err := decodeJSON("access_list", al, "items", &items); err != nil {
			return Snapshot{}, Files{}, unreachable("access list %d has unreadable users", asInt(id))
		}
		if err := decodeJSON("access_list", al, "clients", &clients); err != nil {
			return Snapshot{}, Files{}, unreachable("access list %d has unreadable IP rules", asInt(id))
		}
		for _, it := range items {
			tables["access_list_auth"] = append(tables["access_list_auth"], row{"access_list_id": id, "username": it["username"], "password": ""})
		}
		for _, cl := range clients {
			tables["access_list_client"] = append(tables["access_list_client"], row{"access_list_id": id, "address": cl["address"], "directive": cl["directive"]})
		}
	}

	snap, err = snapshotFromTables("api", tables)
	if err != nil {
		return Snapshot{}, Files{}, unreachable("NPM sent data in an unexpected format")
	}
	files = Files{FromAPI: true, FoundLetsEncrypt: true, LetsEncrypt: map[int]PEMPair{}, CustomSSL: map[int]PEMPair{}}
	var held int64
	for _, cert := range snap.Certificates {
		if cert.Provider != "letsencrypt" {
			continue
		}
		status, b, derr := c.do(ctx, http.MethodGet, "/api/nginx/certificates/"+strconv.Itoa(cert.ID)+"/download", nil, maxAPIZipBytes)
		if ctx.Err() != nil {
			return Snapshot{}, Files{}, unreachable("%v", ctx.Err())
		}
		if derr != nil || status != http.StatusOK {
			continue // that certificate takes the re-issue path
		}
		if pp, ok := readCertZip(b); ok {
			if held+int64(len(pp.Chain)+len(pp.Key)) > MaxPEMBytes {
				files.TooLarge = append(files.TooLarge, cert.ID) // the plan warns per certificate
				continue
			}
			held += int64(len(pp.Chain) + len(pp.Key))
			files.LetsEncrypt[cert.ID] = pp
		}
	}
	return snap, files, nil
}

// tlsUntrusted reports whether err is a failed verification of the server certificate.
func tlsUntrusted(err error) bool {
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verify *tls.CertificateVerificationError
	return errors.As(err, &unknown) || errors.As(err, &host) || errors.As(err, &invalid) || errors.As(err, &verify)
}

// minScrubLen: a secret shorter than this would garble the text when replaced (every "a" of a one-letter password),
// so the whole message is replaced instead.
const minScrubLen = 4

// scrubAPIErr removes the login secrets from the text of err and keeps its kind for errors.Is.
func scrubAPIErr(err error, secrets ...string) error {
	msg := err.Error()
	for _, s := range secrets {
		if s != "" && len(s) < minScrubLen && strings.Contains(msg, s) {
			return &apiErr{err, fmt.Sprintf("%s (details hidden: they could contain the login data)", kindText(err))}
		}
		msg = redact(msg, s)
	}
	if msg == err.Error() {
		return err
	}
	return &apiErr{err, msg}
}

// kindText is the text of the error kind of err (unreachable, login failed, 2FA), for a message without details.
func kindText(err error) string {
	for _, k := range []error{ErrAPI2FA, ErrAPILogin, ErrAPIUnreachable} {
		if errors.Is(err, k) {
			return k.Error()
		}
	}
	return "npm api request failed"
}
