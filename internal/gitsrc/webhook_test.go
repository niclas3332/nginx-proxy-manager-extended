package gitsrc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"testing"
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
