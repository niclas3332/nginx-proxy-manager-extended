package gitsrc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Push is a verified webhook delivery. The payload is only a trigger: callers never build After.
type Push struct {
	Provider, Event, Branch, After string
	Deleted, Ping, Ignored         bool
}

// ErrSignature means the delivery had no signature header or a wrong one.
var ErrSignature = errors.New("webhook signature missing or wrong")

// webhookNow is the clock of the Standard Webhooks timestamp check (a variable for the test).
var webhookNow = time.Now

// standardTolerance is how far webhook-timestamp may be from now.
const standardTolerance = 5 * time.Minute

// VerifyWebhook checks the signature of Ruling 16 (first present header wins) and parses push events.
// secret is the secret string; body is the raw body (≤ 5 MiB, enforced by the caller). Bitbucket Cloud pushes
// (X-Event-Key repo:push) carry their branch in push.changes[].new.name.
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
		{"X-Event-Key", "bitbucket"},
	} {
		if v := h.Get(e.header); v != "" {
			p.Provider, p.Event = e.provider, strings.ToLower(strings.TrimSpace(v))
			break
		}
	}
	switch p.Event {
	case "ping", "diagnostics:ping":
		p.Ping = true
		return p, nil
	case "repo:push":
		return bitbucketPush(p, body)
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

// bitbucketPush reads the branch of a Bitbucket Cloud repo:push: the first change of a branch (new.name; a change
// without new is a deleted branch, old.name). Tag changes are ignored.
func bitbucketPush(p Push, body []byte) (Push, error) {
	type ref struct {
		Type   string `json:"type"`
		Name   string `json:"name"`
		Target struct {
			Hash string `json:"hash"`
		} `json:"target"`
	}
	var pl struct {
		Push struct {
			Changes []struct {
				New *ref `json:"new"`
				Old *ref `json:"old"`
			} `json:"changes"`
		} `json:"push"`
	}
	if err := json.Unmarshal(body, &pl); err != nil {
		return Push{}, fmt.Errorf("webhook payload is not valid JSON: %w", err)
	}
	for _, c := range pl.Push.Changes {
		switch {
		case c.New != nil && c.New.Type == "branch" && c.New.Name != "":
			p.Branch, p.After = c.New.Name, c.New.Target.Hash
			return p, nil
		case c.New == nil && c.Old != nil && c.Old.Type == "branch" && c.Old.Name != "":
			p.Branch, p.Deleted = c.Old.Name, true
			return p, nil
		}
	}
	p.Ignored = true // tags and other refs
	return p, nil
}

// verifySignature applies the first present signature header; all compares are constant time. Order:
// X-Hub-Signature-256 (GitHub), X-Hub-Signature only with sha256= (Bitbucket Cloud), X-Forgejo-Signature and
// X-Gitea-Signature, webhook-signature (Standard Webhooks, GitLab signing tokens), X-Gitlab-Token.
func verifySignature(h http.Header, body []byte, secret string) bool {
	if secret == "" {
		return false
	}
	if v := h.Get("X-Hub-Signature-256"); v != "" {
		hexSig, ok := strings.CutPrefix(v, "sha256=")
		return ok && hmacOK(hexSig, body, secret)
	}
	// only with sha256= (Bitbucket Cloud); a sha1= value is never accepted and falls through, so older Gitea and Gogs
	// senders that add X-Hub-Signature: sha1=… next to X-Gitea-Signature still verify
	if hexSig, ok := strings.CutPrefix(h.Get("X-Hub-Signature"), "sha256="); ok {
		return hmacOK(hexSig, body, secret)
	}
	for _, name := range []string{"X-Forgejo-Signature", "X-Gitea-Signature"} {
		if v := h.Get(name); v != "" {
			return hmacOK(v, body, secret)
		}
	}
	if v := h.Get("Webhook-Signature"); v != "" {
		return standardOK(h, v, body, secret)
	}
	if v := h.Get("X-Gitlab-Token"); v != "" {
		return hmac.Equal([]byte(v), []byte(secret))
	}
	return false
}

// standardOK checks a Standard Webhooks signature: v1,<base64 HMAC-SHA256 of "<webhook-id>.<webhook-timestamp>.<body>">
// (several space-separated signatures, one must match), the key is the base64 after "whsec_" or the raw secret, and
// webhook-timestamp (unix seconds) must be within 5 minutes of now.
func standardOK(h http.Header, sigs string, body []byte, secret string) bool {
	id, ts := h.Get("Webhook-Id"), h.Get("Webhook-Timestamp")
	if id == "" || ts == "" {
		return false
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	if d := webhookNow().Sub(time.Unix(sec, 0)); d > standardTolerance || d < -standardTolerance {
		return false
	}
	key := []byte(secret)
	if rest, ok := strings.CutPrefix(secret, "whsec_"); ok {
		if key, err = base64.StdEncoding.DecodeString(rest); err != nil {
			return false
		}
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id + "." + ts + "."))
	m.Write(body)
	want := m.Sum(nil)
	ok := false
	for _, s := range strings.Fields(sigs) {
		b64, found := strings.CutPrefix(s, "v1,")
		if !found {
			continue
		}
		if got, err := base64.StdEncoding.DecodeString(b64); err == nil && hmac.Equal(got, want) {
			ok = true
		}
	}
	return ok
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
