package notify

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

var testNow = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

func TestRepo(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		r := NewRepo(s, box, func() time.Time { return testNow })

		// Settings defaults.
		if st, err := r.LoadSettings(ctx); err != nil || st != (Settings{true, 30, 14, ""}) {
			t.Fatalf("settings: %+v %v", st, err)
		}

		// Channel secrets are sealed; names are unique.
		ch := &Channel{Name: "tg", Type: "telegram", Enabled: true, Config: map[string]string{"chat_id": "42"}, Secrets: map[string]string{"bot_token": "123:fake-bot-token"}}
		if err := r.CreateChannel(ctx, s.DB, ch); err != nil {
			t.Fatal(err)
		}
		var sealed string
		if err := s.DB.QueryRowContext(ctx, s.Rebind("SELECT secrets_sealed FROM notify_channels WHERE id = ?"), ch.ID).Scan(&sealed); err != nil {
			t.Fatal(err)
		}
		if sealed == "" || strings.Contains(sealed, "fake-bot-token") {
			t.Fatalf("secrets not sealed: %q", sealed)
		}
		got, err := r.GetChannel(ctx, s.DB, ch.ID, true)
		if err != nil || got.Secrets["bot_token"] != "123:fake-bot-token" || got.Config["chat_id"] != "42" {
			t.Fatalf("channel: %+v %v", got, err)
		}
		if err := r.CreateChannel(ctx, s.DB, &Channel{Name: "tg", Type: "ntfy"}); !errors.Is(err, hosts.ErrNameTaken) {
			t.Fatalf("duplicate name: %v", err)
		}

		// A channel used by a rule cannot be deleted.
		rule := &Rule{Name: "all", Enabled: true, EventTypes: []string{"*"}, ChannelIDs: []string{ch.ID}}
		if err := r.CreateRule(ctx, s.DB, rule); err != nil {
			t.Fatal(err)
		}
		if gr, err := r.GetRule(ctx, s.DB, rule.ID); err != nil || len(gr.ChannelIDs) != 1 || gr.EventTypes[0] != "*" {
			t.Fatalf("rule: %+v %v", gr, err)
		}
		if err := r.DeleteChannel(ctx, s.DB, ch.ID); !errors.Is(err, ErrInUse) || !errors.Is(err, hosts.ErrConflict) {
			t.Fatalf("delete used channel: %v", err)
		}

		// The same push endpoint is stored once.
		for range 2 {
			sub := &Subscription{ChannelID: ch.ID, Label: "phone", EndpointHost: "push.example.com", Endpoint: "https://push.example.com/abc", P256DH: "k", Auth: "a"}
			if err := r.AddSubscription(ctx, s.DB, sub); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := r.CountSubscriptions(ctx, s.DB, ch.ID); err != nil || n != 1 {
			t.Fatalf("subscriptions: %d %v", n, err)
		}
		if subs, _, err := r.ListSubscriptions(ctx, s.DB, ch.ID, true); err != nil || len(subs) != 1 || subs[0].Auth != "a" {
			t.Fatalf("list subscriptions: %+v %v", subs, err)
		}

		// Events with deliveries, newest first; prune removes the old one.
		old := &EventRecord{Time: testNow.Add(-40 * 24 * time.Hour), Type: "cert.expiring", Severity: "warning", Title: "old"}
		fresh := &EventRecord{Time: testNow, Type: "cert.expiring", Severity: "warning", Title: "new", HostIDs: []string{"h1"}, Fields: map[string]string{"days_left": "3"}}
		for _, e := range []*EventRecord{old, fresh} {
			if err := r.InsertEvent(ctx, s.DB, e); err != nil {
				t.Fatal(err)
			}
			d := &Delivery{EventID: e.ID, RuleID: rule.ID, RuleName: rule.Name, ChannelID: ch.ID, ChannelName: ch.Name, ChannelType: ch.Type, Status: "pending", NextAttemptAt: e.Time}
			if err := r.InsertDelivery(ctx, s.DB, d); err != nil {
				t.Fatal(err)
			}
		}
		evs, err := r.ListEvents(ctx, s.DB, 10, nil, "")
		if err != nil || len(evs) != 2 || evs[0].Title != "new" || len(evs[0].Deliveries) != 1 || len(evs[1].Deliveries) != 1 || evs[0].Fields["days_left"] != "3" {
			t.Fatalf("events: %+v %v", evs, err)
		}
		if due, err := r.DueDeliveries(ctx, s.DB, testNow, 10); err != nil || len(due) != 2 || due[0].EventID != old.ID {
			t.Fatalf("due: %+v %v", due, err)
		}
		if _, err := r.Prune(ctx, testNow.Add(-30*24*time.Hour), testNow); err != nil {
			t.Fatal(err)
		}
		evs, err = r.ListEvents(ctx, s.DB, 10, nil, "")
		if err != nil || len(evs) != 1 || evs[0].Title != "new" {
			t.Fatalf("after prune: %+v %v", evs, err)
		}
		var n int
		if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM notify_deliveries").Scan(&n); err != nil || n != 1 {
			t.Fatalf("deliveries after prune: %d %v", n, err)
		}

		// Dedup.
		if err := r.MarkSent(ctx, s.DB, rule.ID, "cert.expiring", "k", testNow); err != nil {
			t.Fatal(err)
		}
		if at, ok, err := r.LastSent(ctx, s.DB, rule.ID, "cert.expiring", "k"); err != nil || !ok || !at.Equal(testNow) {
			t.Fatalf("last sent: %v %v %v", at, ok, err)
		}
		if err := r.ClearDedup(ctx, s.DB, "cert.expiring", "k"); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := r.LastSent(ctx, s.DB, rule.ID, "cert.expiring", "k"); err != nil || ok {
			t.Fatalf("after clear: %v %v", ok, err)
		}
	})
}
