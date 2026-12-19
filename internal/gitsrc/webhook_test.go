package gitsrc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestWebhook(t *testing.T) {
	const secret = "whsec-fake-0123456789"
	const after = "0123456789abcdef0123456789abcdef01234567"
	push := []byte(`{"ref":"refs/heads/main","before":"` + after + `","after":"` + after + `"}`)
	sign := func(body []byte) string {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write(body)
		return hex.EncodeToString(m.Sum(nil))
	}
	hdr := func(kv ...string) http.Header {
		h := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			h.Set(kv[i], kv[i+1])
		}
		return h
	}

	tag := []byte(`{"ref":"refs/tags/v1","after":"` + after + `"}`)
	zeros := "0000000000000000000000000000000000000000"
	del := []byte(`{"ref":"refs/heads/feature","after":"` + zeros + `"}`)

	cases := []struct {
		name string
		h    http.Header
		body []byte
		want Push
		err  error
	}{
		{"github push", hdr("X-GitHub-Event", "push", "X-Hub-Signature-256", "sha256="+sign(push)), push,
			Push{Provider: "github", Event: "push", Branch: "main", After: after}, nil},
		{"wrong hex", hdr("X-GitHub-Event", "push", "X-Hub-Signature-256", "sha256="+sign([]byte("other"))), push, Push{}, ErrSignature},
		{"sha1 only", hdr("X-GitHub-Event", "push", "X-Hub-Signature", "sha1="+sign(push)), push, Push{}, ErrSignature},
		{"sha1 prefix in sha256 header", hdr("X-GitHub-Event", "push", "X-Hub-Signature-256", "sha1="+sign(push)), push, Push{}, ErrSignature},
		{"no signature", hdr("X-GitHub-Event", "push"), push, Push{}, ErrSignature},
		{"gitea hex", hdr("X-Gitea-Event", "push", "X-GitHub-Event", "push", "X-Gitea-Signature", sign(push)), push,
			Push{Provider: "gitea", Event: "push", Branch: "main", After: after}, nil},
		{"gitea hex next to X-Hub-Signature sha1", hdr("X-Gitea-Event", "push", "X-Hub-Signature", "sha1="+sign(push), "X-Gitea-Signature", sign(push)), push,
			Push{Provider: "gitea", Event: "push", Branch: "main", After: after}, nil},
		{"forgejo hex", hdr("X-Forgejo-Event", "push", "X-Gitea-Event", "push", "X-Forgejo-Signature", sign(push)), push,
			Push{Provider: "forgejo", Event: "push", Branch: "main", After: after}, nil},
		{"gitlab token", hdr("X-Gitlab-Event", "Push Hook", "X-Gitlab-Token", secret), push,
			Push{Provider: "gitlab", Event: "push hook", Branch: "main", After: after}, nil},
		{"gitlab wrong token", hdr("X-Gitlab-Event", "Push Hook", "X-Gitlab-Token", secret+"x"), push, Push{}, ErrSignature},
		{"ping", hdr("X-GitHub-Event", "ping", "X-Hub-Signature-256", "sha256="+sign([]byte(`{}`))), []byte(`{}`),
			Push{Provider: "github", Event: "ping", Ping: true}, nil},
		{"tag", hdr("X-GitHub-Event", "push", "X-Hub-Signature-256", "sha256="+sign(tag)), tag,
			Push{Provider: "github", Event: "push", Ignored: true}, nil},
		{"gitlab delete", hdr("X-Gitlab-Event", "Push Hook", "X-Gitlab-Token", secret), del,
			Push{Provider: "gitlab", Event: "push hook", Branch: "feature", After: zeros, Deleted: true}, nil},
	}
	for _, c := range cases {
		got, err := VerifyWebhook(c.h, c.body, secret)
		if !errors.Is(err, c.err) || got != c.want {
			t.Errorf("%s: got %+v, %v; want %+v, %v", c.name, got, err, c.want, c.err)
		}
	}

	bad := []byte(`{"ref":`)
	_, err := VerifyWebhook(hdr("X-GitHub-Event", "push", "X-Hub-Signature-256", "sha256="+sign(bad)), bad, secret)
	if err == nil || errors.Is(err, ErrSignature) {
		t.Errorf("invalid JSON with a valid signature: %v", err)
	}
}

// TestWebhookStandardAndBitbucket: GitLab signing tokens (Standard Webhooks, whsec_ key or raw secret, ±5 minutes)
// and Bitbucket Cloud (X-Hub-Signature sha256=, repo:push with push.changes[].new.name).
func TestWebhookStandardAndBitbucket(t *testing.T) {
	now := time.Unix(1800000000, 0)
	webhookNow = func() time.Time { return now }
	defer func() { webhookNow = time.Now }()
	key := []byte("0123456789abcdef0123456789abcdef")
	whsec := "whsec_" + base64.StdEncoding.EncodeToString(key)
	push := []byte(`{"ref":"refs/heads/main","after":"0123456789abcdef0123456789abcdef01234567"}`)
	std := func(k []byte, id string, ts int64, body []byte) http.Header {
		m := hmac.New(sha256.New, k)
		m.Write([]byte(fmt.Sprintf("%s.%d.%s", id, ts, body)))
		h := http.Header{}
		h.Set("X-Gitlab-Event", "Push Hook")
		h.Set("webhook-id", id)
		h.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
		h.Set("webhook-signature", "v1,AAAA v1,"+base64.StdEncoding.EncodeToString(m.Sum(nil)))
		return h
	}
	if p, err := VerifyWebhook(std(key, "msg_1", now.Unix(), push), push, whsec); err != nil || p.Branch != "main" || p.Provider != "gitlab" {
		t.Errorf("whsec key: %+v %v", p, err)
	}
	if _, err := VerifyWebhook(std([]byte("raw-secret-0123456789"), "msg_1", now.Unix()-60, push), push, "raw-secret-0123456789"); err != nil {
		t.Errorf("raw key: %v", err)
	}
	for name, h := range map[string]http.Header{
		"old timestamp":    std(key, "msg_1", now.Unix()-301, push),
		"future timestamp": std(key, "msg_1", now.Unix()+301, push),
		"other key":        std([]byte("other"), "msg_1", now.Unix(), push),
	} {
		if _, err := VerifyWebhook(h, push, whsec); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	h := std(key, "msg_1", now.Unix(), push)
	h.Set("webhook-id", "msg_2")
	if _, err := VerifyWebhook(h, push, whsec); !errors.Is(err, ErrSignature) {
		t.Errorf("signature of another id: %v", err)
	}

	const secret = "bitbucket-secret-123"
	bb := func(body []byte) http.Header {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write(body)
		h := http.Header{}
		h.Set("X-Event-Key", "repo:push")
		h.Set("X-Hub-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
		return h
	}
	body := []byte(`{"push":{"changes":[{"new":{"type":"branch","name":"feature/x","target":{"hash":"abc123"}},"old":null}]}}`)
	if p, err := VerifyWebhook(bb(body), body, secret); err != nil || p != (Push{Provider: "bitbucket", Event: "repo:push", Branch: "feature/x", After: "abc123"}) {
		t.Errorf("bitbucket push: %+v %v", p, err)
	}
	del := []byte(`{"push":{"changes":[{"new":null,"old":{"type":"branch","name":"gone"}}]}}`)
	if p, err := VerifyWebhook(bb(del), del, secret); err != nil || !p.Deleted || p.Branch != "gone" {
		t.Errorf("bitbucket delete: %+v %v", p, err)
	}
	tag := []byte(`{"push":{"changes":[{"new":{"type":"tag","name":"v1"}}]}}`)
	if p, err := VerifyWebhook(bb(tag), tag, secret); err != nil || !p.Ignored {
		t.Errorf("bitbucket tag: %+v %v", p, err)
	}
	if _, err := VerifyWebhook(bb(body), body, secret+"x"); !errors.Is(err, ErrSignature) {
		t.Errorf("bitbucket wrong secret: %v", err)
	}
}
