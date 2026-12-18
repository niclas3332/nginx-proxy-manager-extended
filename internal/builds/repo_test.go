package builds

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

var testNow = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

func TestBuildsRepo(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		r := NewRepo(s, box, func() time.Time { return testNow })
		db := s.DB
		exec := func(query string, args ...any) {
			t.Helper()
			if _, err := db.ExecContext(ctx, s.Rebind(query), args...); err != nil {
				t.Fatal(err)
			}
		}
		const (
			shop = "0193f000-0000-7000-8000-000000000001"
			blog = "0193f000-0000-7000-8000-000000000002"
			api  = "0193f000-0000-7000-8000-000000000003"
		)
		for _, site := range [][2]string{{shop, "shop"}, {blog, "blog"}} {
			exec("INSERT INTO sites (id, name, keep_versions, active_version_id, previous_version_id, next_number, created_at, updated_at) VALUES (?, ?, 10, '', '', 1, 0, 0)", site[0], site[1])
		}
		exec("INSERT INTO apps (id, name, uid, runtime_kind, runtime_version, config_json, env_sealed, port, desired_state, stop_reason, "+
			"active_version_id, previous_version_id, next_number, disk_bytes, created_at, updated_at) VALUES (?, 'api', 200001, 'node', '24.11.0', '{}', '', 0, 'stopped', '', '', '', 1, 0, 0, 0)", api)

		seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
		insert := func(kind TargetKind, target string, mod func(*Source)) *Source {
			t.Helper()
			src := &Source{TargetKind: kind, TargetID: target, Enabled: true, RepoURL: "https://example.test/octo-org/octo-site.git",
				AuthKind: AuthNone, Branch: "main", PollIntervalSeconds: 120, NextPollAt: testNow.Add(time.Hour)}
			if mod != nil {
				mod(src)
			}
			if err := r.InsertSource(ctx, db, src); err != nil {
				t.Fatal(err)
			}
			return src
		}
		shopSrc := insert(TargetSite, shop, func(s *Source) {
			s.AuthKind, s.Token, s.TokenUsername, s.SSHSeed = AuthToken, "fake-token-123", "x-access-token", seed
		})
		blogSrc := insert(TargetSite, blog, func(s *Source) { s.PollNow = true })
		apiSrc := insert(TargetApp, api, func(s *Source) { s.NextPollAt = testNow.Add(-time.Minute) })
		if shopSrc.BuildUID != 210001 || blogSrc.BuildUID != 210002 || apiSrc.BuildUID != 0 {
			t.Fatalf("build uids: %d %d %d", shopSrc.BuildUID, blogSrc.BuildUID, apiSrc.BuildUID)
		}
		if len(shopSrc.WebhookID) != 22 {
			t.Fatalf("webhook id: %q", shopSrc.WebhookID)
		}
		if err := r.InsertSource(ctx, db, &Source{TargetKind: TargetSite, TargetID: shop}); !errors.Is(err, ErrSourceExists) {
			t.Fatalf("second source: %v", err)
		}

		// Secrets are stored sealed and come back opened.
		var tokSeal, keySeal string
		if err := db.QueryRowContext(ctx, s.Rebind("SELECT token_sealed, ssh_key_sealed FROM git_sources WHERE id = ?"), shopSrc.ID).Scan(&tokSeal, &keySeal); err != nil {
			t.Fatal(err)
		}
		if tokSeal == "" || keySeal == "" || strings.Contains(tokSeal+keySeal, "fake-token-123") || bytes.Contains([]byte(tokSeal+keySeal), seed) {
			t.Fatalf("secrets stored in clear: %q %q", tokSeal, keySeal)
		}
		got, err := r.GetSource(ctx, db, shopSrc.ID)
		if err != nil || got.Token != "fake-token-123" || !bytes.Equal(got.SSHSeed, seed) || got.BuildUID != 210001 {
			t.Fatalf("GetSource: %+v %v", got, err)
		}
		if byHook, err := r.SourceByWebhook(ctx, db, shopSrc.WebhookID); err != nil || byHook.ID != shopSrc.ID {
			t.Fatalf("SourceByWebhook: %+v %v", byHook, err)
		}

		// Due: poll_now and an old next_poll_at; not disabled, not interval 0.
		insertSite := func(id, name string) {
			exec("INSERT INTO sites (id, name, keep_versions, active_version_id, previous_version_id, next_number, created_at, updated_at) VALUES (?, ?, 10, '', '', 1, 0, 0)", id, name)
		}
		insertSite("0193f000-0000-7000-8000-000000000004", "off")
		insertSite("0193f000-0000-7000-8000-000000000005", "manual")
		insert(TargetSite, "0193f000-0000-7000-8000-000000000004", func(s *Source) { s.Enabled, s.PollNow = false, true })
		insert(TargetSite, "0193f000-0000-7000-8000-000000000005", func(s *Source) { s.PollIntervalSeconds, s.NextPollAt = 0, testNow.Add(-time.Hour) })
		due, err := r.DueSources(ctx, db, testNow)
		if err != nil {
			t.Fatal(err)
		}
		if len(due) != 2 || due[0].ID != blogSrc.ID || due[1].ID != apiSrc.ID {
			t.Fatalf("due: %+v", due)
		}

		// Deleting the target's source removes its branches and builds (cascade).
		if err := r.PutBranch(ctx, db, &Branch{SourceID: shopSrc.ID, Name: "main", HeadSHA: "abc"}); err != nil {
			t.Fatal(err)
		}
		b := &Build{SourceID: shopSrc.ID, Branch: "main", Trigger: TriggerManual, Status: StatusQueued, Stage: StageQueued}
		if err := r.InsertBuild(ctx, db, b); err != nil || b.Number != 1 || b.TargetID != shop {
			t.Fatalf("InsertBuild: %+v %v", b, err)
		}
		if err := r.DeleteSourcesOfTarget(ctx, db, TargetSite, shop); err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"git_sources", "git_branches", "builds"} {
			var n int
			col := "source_id"
			if table == "git_sources" {
				col = "id"
			}
			if err := db.QueryRowContext(ctx, s.Rebind("SELECT COUNT(*) FROM "+table+" WHERE "+col+" = ?"), shopSrc.ID).Scan(&n); err != nil || n != 0 {
				t.Fatalf("%s left: %d %v", table, n, err)
			}
		}
	})
}

func TestPreviewSlug(t *testing.T) {
	none := func(string) bool { return false }
	for in, want := range map[string]string{"feature/login": "feature-login", "Feature_A": "feature-a", "ä/ö": "branch"} {
		if got := PreviewSlug(in, none); got != want {
			t.Errorf("PreviewSlug(%q) = %q, want %q", in, got, want)
		}
	}
	long := PreviewSlug(strings.Repeat("abc-", 17)+"xy", none) // 70 characters, the cut ends on "-"
	if len(long) > 40 || strings.HasSuffix(long, "-") {
		t.Errorf("long slug %q", long)
	}
	taken := func(s string) bool { return s == "feature-a" }
	first, second := PreviewSlug("feature/a", taken), PreviewSlug("feature/a", taken)
	if first != second || len(first) != len("feature-a-")+6 || !strings.HasPrefix(first, "feature-a-") {
		t.Errorf("taken slug %q %q", first, second)
	}
}

// TestCountInterrupted: the LIKE and <> of CountInterrupted on both dialects.
func TestCountInterrupted(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		r := NewRepo(s, box, func() time.Time { return testNow })
		const shop = "0193f000-0000-7000-8000-000000000001"
		if _, err := s.DB.ExecContext(ctx, s.Rebind("INSERT INTO sites (id, name, keep_versions, active_version_id, previous_version_id, next_number, created_at, updated_at) VALUES (?, 'shop', 10, '', '', 1, 0, 0)"), shop); err != nil {
			t.Fatal(err)
		}
		src := &Source{TargetKind: TargetSite, TargetID: shop, Enabled: true, RepoURL: "https://example.test/octo-org/octo-site.git",
			AuthKind: AuthNone, Branch: "main", PollIntervalSeconds: 120}
		if err := r.InsertSource(ctx, s.DB, src); err != nil {
			t.Fatal(err)
		}
		add := func(errText string) Build {
			t.Helper()
			b := &Build{SourceID: src.ID, Branch: "main", Commit: gitsrc.CommitInfo{SHA: "abc123"}, Trigger: TriggerPoll, Status: StatusFailed, Stage: StageBuild, Error: errText}
			if err := r.InsertBuild(ctx, s.DB, b); err != nil {
				t.Fatal(err)
			}
			return *b
		}
		add(interruptedText + " during the build")
		add(interruptedText + " during the deploy")
		add("npm run build: exit code 1")
		cur := add(interruptedText + " now")
		if n, err := r.CountInterrupted(ctx, s.DB, cur); err != nil || n != 2 {
			t.Fatalf("CountInterrupted: %d %v, want 2", n, err)
		}
	})
}
