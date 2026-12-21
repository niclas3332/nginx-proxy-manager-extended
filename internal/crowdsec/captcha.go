package crowdsec

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
)

// Captcha page (P18 g3a #5): nginx sends every request of an address with a captcha marker file to the captcha
// socket (location = /.npme-captcha, headers X-Real-IP and X-NPME-URI). GET shows the provider widget; the widget
// posts the form back to the same URL, npme verifies the answer at the provider, removes the address's marker for the
// grace time (Solved) and redirects to the URL with 303.

const (
	verifyTimeout   = 10 * time.Second
	maxVerifyBytes  = 64 << 10
	maxCaptchaForm  = 16 << 10
	turnstileVerify = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	hcaptchaVerify  = "https://api.hcaptcha.com/siteverify"
)

type captchaProvider struct {
	script, widgetClass, field, verify string
	sources                            string // CSP sources of the provider (script, frame, style, connect)
}

var captchaProviders = map[string]captchaProvider{
	CaptchaTurnstile: {
		script: "https://challenges.cloudflare.com/turnstile/v0/api.js", widgetClass: "cf-turnstile",
		field: "cf-turnstile-response", verify: turnstileVerify, sources: "https://challenges.cloudflare.com",
	},
	CaptchaHCaptcha: {
		script: "https://js.hcaptcha.com/1/api.js", widgetClass: "h-captcha",
		field: "h-captcha-response", verify: hcaptchaVerify, sources: "https://hcaptcha.com https://*.hcaptcha.com",
	},
}

var captchaPage = template.Must(template.New("captcha").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>Check that you are human</title>
<style nonce="{{.Nonce}}">body{font-family:system-ui,sans-serif;background:#f6f7f9;color:#1d2330;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}
main{background:#fff;border:1px solid #dde1e7;border-radius:12px;padding:28px 32px;max-width:420px}h1{font-size:20px;margin:0 0 8px}p{font-size:14px;color:#5b6472;margin:0 0 18px}.err{color:#b42318}</style>
<script nonce="{{.Nonce}}">function npmeSolved(){document.getElementById("npme-captcha").submit()}</script>
<script src="{{.Script}}" async defer></script></head>
<body><main><h1>Check that you are human</h1>
<p>Your network was flagged for unusual traffic. Solve the check to continue.</p>
{{if .Failed}}<p class="err">The check failed. Try again.</p>{{end}}
<form id="npme-captcha" method="post" action="{{.Action}}"><input type="hidden" name="npme_captcha" value="1">
<div class="{{.WidgetClass}}" data-sitekey="{{.SiteKey}}" data-callback="npmeSolved"></div>
<noscript><p>This check needs JavaScript.</p></noscript></form></main></body></html>
`))

// CaptchaHandler is the handler of the captcha socket. verifyClient nil = a client with a 10 s timeout, no redirects
// and the environment proxies.
func (s *Service) CaptchaHandler(verifyClient *http.Client) http.Handler {
	if verifyClient == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		verifyClient = &http.Client{Transport: t, Timeout: verifyTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		ip, err := netip.ParseAddr(r.Header.Get("X-Real-IP"))
		provider, siteKey, secret, ok := s.CaptchaConfig()
		if err != nil || !ok {
			// no captcha configured (any more): the marker goes away with the next sync; let the client try again
			if err == nil {
				s.Solved(ip)
			}
			http.Redirect(w, r, target(r), http.StatusSeeOther)
			return
		}
		ip = ip.WithZone("").Unmap()
		p := captchaProviders[provider]
		failed := false
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, maxCaptchaForm)
			if r.ParseForm() == nil && r.PostForm.Get("npme_captcha") == "1" {
				answer := r.PostForm.Get(p.field)
				switch ok, err := verifyCaptcha(r.Context(), verifyClient, p.verify, secret, siteKey, provider, answer, ip); {
				case err != nil:
					s.m.CrowdSecCaptcha("error")
					s.logError("crowdsec: the captcha provider could not be asked", err)
					failed = true
				case ok:
					s.m.CrowdSecCaptcha("solved")
					s.count(analytics.CSCaptchaSolved)
					s.Solved(ip)
					http.Redirect(w, r, target(r), http.StatusSeeOther)
					return
				default:
					s.m.CrowdSecCaptcha("failed")
					s.count(analytics.CSCaptchaFailed)
					failed = true
				}
			}
		}
		nonce := newNonce()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"' "+p.sources+"; frame-src "+p.sources+
			"; style-src 'nonce-"+nonce+"' "+p.sources+"; connect-src "+p.sources+"; img-src "+p.sources+
			"; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = captchaPage.Execute(w, map[string]any{"Nonce": nonce, "Script": p.script, "WidgetClass": p.widgetClass,
			"SiteKey": siteKey, "Action": target(r), "Failed": failed})
	})
}

// target is the URL the client asked for (X-NPME-URI = $request_uri): a path, never another host.
func target(r *http.Request) string {
	u := r.Header.Get("X-NPME-URI")
	// browsers drop tabs and line breaks from URLs ("/\t/x" would become "//x"): refuse every control character
	if !strings.HasPrefix(u, "/") || strings.HasPrefix(u, "//") || strings.HasPrefix(u, "/\\") ||
		strings.ContainsFunc(u, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "/"
	}
	return u
}

func newNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// verifyCaptcha asks the provider whether answer is a valid solution for ip.
func verifyCaptcha(ctx context.Context, c *http.Client, endpoint, secret, siteKey, provider, answer string, ip netip.Addr) (bool, error) {
	if answer == "" || len(answer) > 4096 {
		return false, nil
	}
	form := url.Values{"secret": {secret}, "response": {answer}, "remoteip": {ip.String()}}
	if provider == CaptchaHCaptcha {
		form.Set("sitekey", siteKey)
	}
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false, errConnect
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		return false, classify(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, classError("HTTP " + strconv.Itoa(resp.StatusCode))
	}
	var out struct {
		Success bool `json:"success"`
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxVerifyBytes))
	if err != nil {
		return false, classify(err)
	}
	if json.Unmarshal(b, &out) != nil {
		return false, errInvalid
	}
	return out.Success, nil
}
