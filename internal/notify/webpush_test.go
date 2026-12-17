package notify

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWebPushEncryptRFC8291(t *testing.T) {
	priv, err := ecdh.P256().NewPrivateKey(mustB64(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := encryptPayload([]byte("When I grow up, I want to be a watermelon"),
		mustB64(t, "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
		mustB64(t, "BTBZMqHH6r4Tts7J_aSIgg"), priv, mustB64(t, "DGv6ra1nlYgDCS1FRnbzlw"))
	if err != nil {
		t.Fatal(err)
	}
	want := "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
	if got := b64.EncodeToString(out); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestVAPIDAuthorization(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := priv.Bytes()
	k, err := vapidFromRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	h, err := vapidAuthorization("https://push.example.test/send/abc", k, "ops@example.test", now)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^vapid t=[^,]+, k=[A-Za-z0-9_-]{87}$`).MatchString(h) {
		t.Fatalf("header: %s", h)
	}
	jwt := strings.TrimPrefix(strings.SplitN(h, ",", 2)[0], "vapid t=")
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt: %s", jwt)
	}
	sig := mustB64(t, parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(&priv.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("signature does not verify")
	}
	var c struct {
		Aud, Sub string
		Exp      int64
	}
	if err := json.Unmarshal(mustB64(t, parts[1]), &c); err != nil {
		t.Fatal(err)
	}
	if c.Aud != "https://push.example.test" || c.Sub != "mailto:ops@example.test" || c.Exp != now.Add(12*time.Hour).Unix() {
		t.Fatalf("claims: %+v", c)
	}
}

// decryptPush is the browser side of RFC 8291 for one record.
func decryptPush(t *testing.T, body []byte, uaPriv *ecdh.PrivateKey, auth []byte) []byte {
	t.Helper()
	salt, idlen := body[:16], int(body[20])
	asPubB := body[21 : 21+idlen]
	asPub, err := ecdh.P256().NewPublicKey(asPubB)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := uaPriv.ECDH(asPub)
	if err != nil {
		t.Fatal(err)
	}
	prkKey, _ := hkdf.Extract(sha256.New, secret, auth)
	info := append(append([]byte("WebPush: info\x00"), uaPriv.PublicKey().Bytes()...), asPubB...)
	ikm, _ := hkdf.Expand(sha256.New, prkKey, string(info), 32)
	prk, _ := hkdf.Extract(sha256.New, ikm, salt)
	cek, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	nonce, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	blk, _ := aes.NewCipher(cek)
	gcm, _ := cipher.NewGCM(blk)
	plain, err := gcm.Open(nil, nonce, body[21+idlen:], nil)
	if err != nil {
		t.Fatal(err)
	}
	if plain[len(plain)-1] != 0x02 {
		t.Fatal("missing delimiter")
	}
	return plain[:len(plain)-1]
}

func TestWebPushSend(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		repo := NewRepo(s, box, time.Now)

		k1, err := loadOrCreateVAPID(ctx, s, box)
		if err != nil {
			t.Fatal(err)
		}
		k2, err := loadOrCreateVAPID(ctx, s, box)
		if err != nil || k1.PublicKey() != k2.PublicKey() {
			t.Fatalf("vapid not stable: %v", err)
		}
		stored, _, _ := s.KVGet(ctx, vapidKVKey)
		raw, _ := k1.priv.Bytes()
		if strings.Contains(stored, b64.EncodeToString(raw)) {
			t.Fatal("vapid key stored in clear")
		}

		uaPriv, _ := ecdh.P256().GenerateKey(rand.Reader)
		auth := make([]byte, 16)
		rand.Read(auth)

		var got struct {
			hdr  http.Header
			body []byte
		}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/push/busy" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if r.URL.Path == "/push/gone" {
				w.WriteHeader(http.StatusGone)
				return
			}
			got.hdr = r.Header.Clone()
			got.body, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		base := "https://localhost:" + u.Port()

		ch := &Channel{Name: "push", Type: "webpush", Enabled: true}
		if err := repo.CreateChannel(ctx, s.DB, ch); err != nil {
			t.Fatal(err)
		}
		add := func(path string) *Subscription {
			sub := &Subscription{ChannelID: ch.ID, Label: "x", EndpointHost: "localhost", Endpoint: base + path,
				P256DH: b64.EncodeToString(uaPriv.PublicKey().Bytes()), Auth: b64.EncodeToString(auth)}
			tx, err := s.DB.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := repo.AddSubscription(ctx, tx, sub); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			return sub
		}
		// The httptest certificate is valid for example.com, not localhost.
		hc := srv.Client()
		hc.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
		env := &sendEnv{HTTP: hc, Now: time.Now, push: &pushEnv{
			keys:    func(context.Context) (vapidKeys, error) { return k1, nil },
			subject: func(context.Context) string { return "" },
			repo:    repo, db: s.DB, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		}}
		msg := Message{Severity: events.Critical, Title: "Cert failed", Body: "b", Path: "/certs", Tag: "t"}

		if err := sendWebPush(ctx, env, *ch, msg); err == nil || !strings.Contains(err.Error(), "no browser") {
			t.Fatalf("no subscriptions: %v", err)
		}
		ok := add("/push/1")
		gone := add("/push/gone")
		if err := sendWebPush(ctx, env, *ch, msg); err != nil {
			t.Fatal(err)
		}
		if got.hdr.Get("Content-Encoding") != "aes128gcm" || got.hdr.Get("TTL") != "86400" || got.hdr.Get("Urgency") != "high" ||
			!strings.HasPrefix(got.hdr.Get("Authorization"), "vapid t=") {
			t.Fatalf("headers: %v", got.hdr)
		}
		var p pushPayload
		if err := json.Unmarshal(decryptPush(t, got.body, uaPriv, auth), &p); err != nil || p.Title != "Cert failed" || p.Severity != "critical" {
			t.Fatalf("payload: %+v %v", p, err)
		}
		subs, _, _ := repo.ListSubscriptions(ctx, s.DB, ch.ID, false)
		if len(subs) != 1 || subs[0].ID != ok.ID || subs[0].LastSuccessAt.IsZero() {
			t.Fatalf("subscriptions after send: %+v (gone %s)", subs, gone.ID)
		}

		// Only an expired subscription: error, and it is removed.
		if err := repo.DeleteSubscription(ctx, s.DB, ch.ID, ok.ID); err != nil {
			t.Fatal(err)
		}
		add("/push/gone")
		if err := sendWebPush(ctx, env, *ch, msg); err == nil {
			t.Fatal("expected error when every subscription is gone")
		}
		if n, _ := repo.CountSubscriptions(ctx, s.DB, ch.ID); n != 0 {
			t.Fatalf("expired subscription kept: %d", n)
		}

		// A temporary failure next to an expired subscription stays retryable (410 last in list order).
		add("/push/busy")
		gone2 := add("/push/gone")
		err = sendWebPush(ctx, env, *ch, msg)
		var se *SendError
		if !errors.As(err, &se) || se.Permanent {
			t.Fatalf("expected transient error, got %v", err)
		}
		subs, _, _ = repo.ListSubscriptions(ctx, s.DB, ch.ID, false)
		if len(subs) != 1 || subs[0].ID == gone2.ID {
			t.Fatalf("expired subscription kept: %+v", subs)
		}
	})
}

func TestBuildPushPayloadCuts(t *testing.T) {
	b, err := buildPushPayload(Message{Title: "t", Body: strings.Repeat("ä", 5000)})
	if err != nil || len(b) > maxPushPayload || !json.Valid(b) {
		t.Fatalf("len %d err %v", len(b), err)
	}
}
