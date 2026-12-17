package gitsrc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Push is a verified webhook delivery. The payload is only a trigger: callers never build After.
type Push struct {
	Provider, Event, Branch, After string
	Deleted, Ping, Ignored         bool
}

// ErrSignature means the delivery had no signature header or a wrong one.
var ErrSignature = errors.New("webhook signature missing or wrong")

// VerifyWebhook checks the signature of Ruling 16 (first present header wins) and parses push events.
// secret is the secret string; body is the raw body (≤ 5 MiB, enforced by the caller).
func VerifyWebhook(h http.Header, body []byte, secret string) (Push, error) {
	if !verifySignature(h, body, secret) {
		return Push{}, ErrSignature
	}
	p := Push{}
	for _, e := range []struct{ header, provider string }{
		{"X-Forgejo-Event", "forgejo"},
		{"X-Gitea-Event", "gitea"},
		{"X-Gitlab-Event", "gitlab"},
		{"X-GitHub-Event", "github"},
	} {
		if v := h.Get(e.header); v != "" {
			p.Provider, p.Event = e.provider, strings.ToLower(strings.TrimSpace(v))
			break
		}
	}
	switch p.Event {
	case "ping":
		p.Ping = true
		return p, nil
	case "push", "push hook":
	default:
		p.Ignored = true
		return p, nil
	}
	var pl struct {
		Ref     string `json:"ref"`
		After   string `json:"after"`
		Deleted bool   `json:"deleted"`
	}
	if err := json.Unmarshal(body, &pl); err != nil {
		return Push{}, fmt.Errorf("webhook payload is not valid JSON: %w", err)
	}
	branch, ok := strings.CutPrefix(pl.Ref, "refs/heads/")
	if !ok || branch == "" {
		p.Ignored = true // tags and other refs
		return p, nil
	}
	p.Branch, p.After = branch, pl.After
	p.Deleted = pl.Deleted || (pl.After != "" && strings.Trim(pl.After, "0") == "")
	return p, nil
}

// verifySignature applies the first present signature header; all compares are constant time.
func verifySignature(h http.Header, body []byte, secret string) bool {
	if secret == "" {
		return false
	}
	if v := h.Get("X-Hub-Signature-256"); v != "" {
		hexSig, ok := strings.CutPrefix(v, "sha256=")
		return ok && hmacOK(hexSig, body, secret)
	}
	for _, name := range []string{"X-Forgejo-Signature", "X-Gitea-Signature"} {
		if v := h.Get(name); v != "" {
			return hmacOK(v, body, secret)
		}
	}
	if v := h.Get("X-Gitlab-Token"); v != "" {
		return hmac.Equal([]byte(v), []byte(secret))
	}
	return false
}

func hmacOK(hexSig string, body []byte, secret string) bool {
	sig, err := hex.DecodeString(strings.TrimSpace(hexSig))
	if err != nil {
		return false
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	return hmac.Equal(m.Sum(nil), sig)
}
