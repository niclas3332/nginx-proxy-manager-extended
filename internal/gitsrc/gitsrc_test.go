package gitsrc

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

func TestParseURL(t *testing.T) {
	ok := []struct {
		raw, want string
		port      int
	}{
		{"https://github.com/octo-org/octo-site.git", "https://github.com/octo-org/octo-site.git", 0},
		{"http://192.0.2.10:3000/octo-org/octo-site", "http://192.0.2.10:3000/octo-org/octo-site", 3000},
		{"ssh://git@gitlab.example.test:2222/g/p.git", "ssh://git@gitlab.example.test:2222/g/p.git", 2222},
		{"git@github.com:octo-org/octo-site.git", "git@github.com:octo-org/octo-site.git", 0},
		{"git@gitea.example.test:/srv/git/site.git", "ssh://git@gitea.example.test/srv/git/site.git", 0},
	}
	for _, c := range ok {
		u, err := ParseURL(c.raw, false)
		if err != nil {
			t.Fatalf("%s: %v", c.raw, err)
		}
		if u.String() != c.want || u.Port != c.port {
			t.Errorf("%s: got %q port %d, want %q port %d", c.raw, u.String(), u.Port, c.want, c.port)
		}
	}

	bad := []string{
		"https://u:p@github.com/x",
		"ftp://x/y",
		"file:///tmp/x",
		"git@github.com:",
		"ssh://github.com/x",
		"https://github.com/octo org/x",
		"https://github.com/" + strings.Repeat("a", 1025-len("https://github.com/")),
	}
	for _, raw := range bad {
		_, err := ParseURL(raw, false)
		var ve *hosts.ValidationError
		if !errors.As(err, &ve) || ve.Field != "repo_url" {
			t.Errorf("%.40s: got %v, want a repo_url validation error", raw, err)
		}
	}
	if u, err := ParseURL("file:///tmp/x", true); err != nil || u.String() != "file:///tmp/x" {
		t.Errorf("file URL with allowFile: %v %q", err, u.String())
	}
}

func TestHostKeys(t *testing.T) {
	want := map[string]string{
		"github.com":    "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
		"gitlab.com":    "SHA256:eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8",
		"codeberg.org":  "SHA256:mIlxA9k46MmM6qdJOdMnAQpzGxF4WIVVL+fj+wZbw0g",
		"bitbucket.org": "SHA256:ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM",
	}
	got := map[string]string{}
	var githubKey ssh.PublicKey
	for _, line := range strings.Split(string(knownHostsFile), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || strings.HasPrefix(f[0], "#") || f[1] != ssh.KeyAlgoED25519 {
			continue
		}
		fp, err := KeyFingerprint(line)
		if err != nil {
			t.Fatal(err)
		}
		got[f[0]] = fp
		if f[0] == "github.com" {
			githubKey, _ = parseKeyLine(line)
		}
	}
	for h, fp := range want {
		if got[h] != fp {
			t.Errorf("%s ed25519: got %q, want %q", h, got[h], fp)
		}
	}
	if len(got) != len(want) {
		t.Errorf("ed25519 lines for %v, want exactly %v", got, want)
	}

	fresh := func() ssh.PublicKey {
		k, err := GenerateKey("test")
		if err != nil {
			t.Fatal(err)
		}
		pk, err := parseKeyLine(k.Public)
		if err != nil {
			t.Fatal(err)
		}
		return pk
	}
	status := func(err error) HostKeyStatus {
		var he *HostKeyError
		if !errors.As(err, &he) {
			t.Fatalf("got %v, want *HostKeyError", err)
		}
		return he.Status
	}

	if !Pinned("github.com") || Pinned("gitea.example.test") {
		t.Error("Pinned")
	}
	if err := HostKeyCallback("github.com", 22, "", nil)("github.com:22", nil, githubKey); err != nil {
		t.Errorf("pinned github key: %v", err)
	}
	if st := status(HostKeyCallback("github.com", 22, "", nil)("github.com:22", nil, fresh())); st != HostKeyMismatch {
		t.Errorf("other key for github.com: %s", st)
	}

	key := fresh()
	var seen string
	err := HostKeyCallback("gitea.example.test", 22, "", &seen)("", nil, key)
	var he *HostKeyError
	if !errors.As(err, &he) || he.Status != HostKeyUnknown || he.Fingerprint != ssh.FingerprintSHA256(key) || he.Line == "" || seen != he.Line {
		t.Fatalf("unknown host: %v %+v seen %q", err, he, seen)
	}
	if !strings.HasPrefix(he.Line, "gitea.example.test ssh-ed25519 ") {
		t.Errorf("line %q", he.Line)
	}
	if err := HostKeyCallback("gitea.example.test", 22, he.Line, nil)("", nil, key); err != nil {
		t.Errorf("trusted line: %v", err)
	}
	if st := status(HostKeyCallback("gitea.example.test", 22, he.Line, nil)("", nil, fresh())); st != HostKeyMismatch {
		t.Errorf("other key than trusted: %s", st)
	}
	err = HostKeyCallback("gitea.example.test", 2222, "", nil)("", nil, key)
	if !errors.As(err, &he) || !strings.HasPrefix(he.Line, "[gitea.example.test]:2222 ") {
		t.Errorf("port 2222: %v", err)
	}
}
