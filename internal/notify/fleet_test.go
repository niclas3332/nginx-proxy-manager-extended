package notify

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// A pending retry of a fleet outage event ends as suppressed once the outage was resolved; other events keep
// retrying.
func TestDeliverDropsResolvedFleet(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
		clk := &testClock{t: t0}
		rec := &sendRecorder{err: &SendError{Text: "HTTP 503"}}
		svc := New(Options{Store: s, Box: box, Audit: audit.NewLogger(s, clk.now), Location: time.UTC, Now: clk.now,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
		svc.send = rec.send
		ch, err := svc.CreateChannel(ctx, dispatchActor, Channel{Name: "hook", Type: "webhook", Enabled: true,
			Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": "https://hooks.example.test/x"}}, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.CreateRule(ctx, dispatchActor, Rule{Name: "all", Enabled: true, EventTypes: []string{"*"}, ChannelIDs: []string{ch.ID}}, false); err != nil {
			t.Fatal(err)
		}
		for _, typ := range []string{events.FleetInstanceOffline, events.NginxReloadFailed} {
			svc.Publish(events.Event{Type: typ, Key: "k", Title: "down"})
			if err := svc.handle(ctx, <-svc.queue); err != nil {
				t.Fatal(err)
			}
		}
		if err := svc.deliverDue(ctx); err != nil { // first attempt fails, both stay pending
			t.Fatal(err)
		}
		clk.set(t0.Add(30 * time.Second))
		for _, typ := range []string{events.FleetInstanceOffline, events.NginxReloadFailed} {
			svc.Resolve(typ, "k")
			if err := svc.handle(ctx, <-svc.queue); err != nil {
				t.Fatal(err)
			}
		}
		clk.set(t0.Add(2 * time.Minute))
		if err := svc.deliverDue(ctx); err != nil {
			t.Fatal(err)
		}
		list, err := svc.ListEvents(ctx, 10, nil, "")
		if err != nil || len(list) != 2 {
			t.Fatalf("events %+v %v", list, err)
		}
		for _, e := range list {
			d := e.Deliveries[0]
			switch e.Type {
			case events.FleetInstanceOffline:
				if d.Status != "suppressed" || d.Reason != "resolved" || d.Attempts != 1 {
					t.Errorf("fleet delivery: %+v", d)
				}
			default:
				if d.Status != "pending" || d.Attempts != 2 {
					t.Errorf("other delivery: %+v", d)
				}
			}
		}
	})
}

// A channel with the fleet VAPID secret signs its pushes with that key and links to the fleet path.
func TestWebPushChannelVAPID(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		repo := NewRepo(s, box, time.Now)
		own, err := loadOrCreateVAPID(ctx, s, box)
		if err != nil {
			t.Fatal(err)
		}
		ctrlPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := ctrlPriv.Bytes()
		ctrl, err := vapidFromRaw(raw)
		if err != nil {
			t.Fatal(err)
		}

		var mu sync.Mutex
		var authHdr string
		var body []byte
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			authHdr = r.Header.Get("Authorization")
			body, _ = io.ReadAll(r.Body)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)

		ch := &Channel{Name: "push", Type: "webpush", Enabled: true, Secrets: map[string]string{FleetVAPIDSecret: b64.EncodeToString(raw)}}
		if err := repo.CreateChannel(ctx, s.DB, ch); err != nil {
			t.Fatal(err)
		}
		uaPriv, _ := ecdh.P256().GenerateKey(rand.Reader)
		auth := make([]byte, 16)
		_, _ = rand.Read(auth)
		sub := &Subscription{ChannelID: ch.ID, Label: "x", EndpointHost: "localhost", Endpoint: "https://localhost:" + u.Port() + "/push/1",
			P256DH: b64.EncodeToString(uaPriv.PublicKey().Bytes()), Auth: b64.EncodeToString(auth)}
		if err := repo.AddSubscription(ctx, s.DB, sub); err != nil {
			t.Fatal(err)
		}
		hc := srv.Client()
		hc.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
		env := &sendEnv{HTTP: hc, Now: time.Now, push: &pushEnv{
			keys:      func(context.Context) (vapidKeys, error) { return own, nil },
			subject:   func(context.Context) string { return "" },
			fleetPath: func(context.Context) string { return "/fleet?instance=edge" },
			repo:      repo, db: s.DB, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		}}
		stored, err := repo.GetChannel(ctx, s.DB, ch.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := sendWebPush(ctx, env, stored, Message{Title: "t", Body: "b", Path: "/certs"}); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		_, k, ok := strings.Cut(authHdr, ", k=")
		if !ok || k != ctrl.PublicKey() || k == own.PublicKey() {
			t.Fatalf("authorization %q: want k=%s", authHdr, ctrl.PublicKey())
		}
		if p := string(decryptPush(t, body, uaPriv, auth)); !strings.Contains(p, `"path":"/fleet?instance=edge"`) {
			t.Fatalf("payload %s", p)
		}
	})
}
