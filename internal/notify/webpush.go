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
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

func init() { senders["webpush"] = sendWebPush }

const (
	maxPushPayload   = 3 << 10
	vapidKVKey       = "notify.vapid"
	vapidAAD         = "notify_vapid"
	vapidDefaultSub  = "https://github.com/niclas3332/nginx-proxy-manager-extended"
	pushRecordSize   = 4096
	pushDefaultTTL   = "86400"
	vapidTokenMaxAge = 12 * time.Hour
)

var b64 = base64.RawURLEncoding

type vapidKeys struct {
	priv *ecdsa.PrivateKey
	pub  []byte // 65-byte uncompressed point
}

// PublicKey is the applicationServerKey for browsers (base64url, no padding).
func (k vapidKeys) PublicKey() string { return b64.EncodeToString(k.pub) }

func vapidFromRaw(raw []byte) (vapidKeys, error) {
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return vapidKeys{}, err
	}
	pub, err := priv.PublicKey.Bytes()
	if err != nil {
		return vapidKeys{}, err
	}
	return vapidKeys{priv: priv, pub: pub}, nil
}

// loadOrCreateVAPID reads kv notify.vapid (sealed base64url raw key) or creates and stores a new P-256 key.
func loadOrCreateVAPID(ctx context.Context, s *store.Store, box *secretbox.Box) (vapidKeys, error) {
	v, ok, err := s.KVGet(ctx, vapidKVKey)
	if err != nil {
		return vapidKeys{}, err
	}
	if ok {
		plain, err := box.Open(v, vapidAAD)
		if err != nil {
			return vapidKeys{}, errors.New("vapid key: cannot open")
		}
		raw, err := b64.DecodeString(string(plain))
		if err != nil {
			return vapidKeys{}, errors.New("vapid key: invalid")
		}
		return vapidFromRaw(raw)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return vapidKeys{}, err
	}
	raw, err := priv.Bytes()
	if err != nil {
		return vapidKeys{}, err
	}
	sealed, err := box.Seal([]byte(b64.EncodeToString(raw)), vapidAAD)
	if err != nil {
		return vapidKeys{}, err
	}
	if err := s.KVSet(ctx, vapidKVKey, sealed); err != nil {
		return vapidKeys{}, err
	}
	return vapidFromRaw(raw)
}

// encryptPayload is RFC 8291 aes128gcm with one record (rs 4096): header salt|rs|idlen(65)|as_public, then
// AES-128-GCM(plaintext || 0x02). asPriv and salt are random in production; tests pass the RFC values.
func encryptPayload(plaintext, uaPublic, authSecret []byte, asPriv *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	if len(plaintext) > pushRecordSize-86-17 {
		return nil, errors.New("payload too large")
	}
	uaPub, err := ecdh.P256().NewPublicKey(uaPublic)
	if err != nil {
		return nil, errors.New("invalid p256dh key")
	}
	secret, err := asPriv.ECDH(uaPub)
	if err != nil {
		return nil, errors.New("invalid p256dh key")
	}
	asPub := asPriv.PublicKey().Bytes()
	prkKey, err := hkdf.Extract(sha256.New, secret, authSecret)
	if err != nil {
		return nil, err
	}
	info := append(append([]byte("WebPush: info\x00"), uaPublic...), asPub...)
	ikm, err := hkdf.Expand(sha256.New, prkKey, string(info), 32)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, err
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 86+len(plaintext)+1+gcm.Overhead())
	out = append(out, salt...)
	out = binary.BigEndian.AppendUint32(out, pushRecordSize)
	out = append(out, byte(len(asPub)))
	out = append(out, asPub...)
	return gcm.Seal(out, nonce, append(append([]byte{}, plaintext...), 0x02), nil), nil
}

// vapidAuthorization returns "vapid t=<jwt>, k=<pub b64url>". subject is the contact e-mail ("" = project URL).
func vapidAuthorization(endpoint string, k vapidKeys, subject string, now time.Time) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid endpoint")
	}
	sub := vapidDefaultSub
	if subject != "" {
		sub = subject
		if !strings.HasPrefix(strings.ToLower(subject), "mailto:") {
			sub = "mailto:" + subject
		}
	}
	claims, err := json.Marshal(map[string]any{
		"aud": u.Scheme + "://" + u.Host,
		"exp": now.Add(vapidTokenMaxAge).Unix(),
		"sub": sub,
	})
	if err != nil {
		return "", err
	}
	signing := b64.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`)) + "." + b64.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return "vapid t=" + signing + "." + b64.EncodeToString(sig) + ", k=" + k.PublicKey(), nil
}

type pushEnv struct {
	keys    func(ctx context.Context) (vapidKeys, error) // cached after the first load
	subject func(ctx context.Context) string
	// fleetPath returns the link path of pushes through a channel copied from the fleet controller for the event
	// path ("" = keep)
	fleetPath func(ctx context.Context, eventPath string) string
	repo      *Repo
	db        *sql.DB
	log       *slog.Logger
}

type pushPayload struct {
	Title    string `json:"title"`
	Body     string `json:"body"`
	Path     string `json:"path"`
	Tag      string `json:"tag"`
	Severity string `json:"severity"`
}

// buildPushPayload cuts the body (at a rune boundary) until the JSON is at most maxPushPayload bytes.
func buildPushPayload(m Message) ([]byte, error) {
	p := pushPayload{Title: m.Title, Body: m.Body, Path: m.Path, Tag: m.Tag, Severity: string(m.Severity)}
	for {
		b, err := json.Marshal(p)
		if err != nil {
			return nil, err
		}
		if len(b) <= maxPushPayload {
			return b, nil
		}
		if p.Body == "" {
			return nil, &SendError{Text: "message too large", Permanent: true}
		}
		cut := len(p.Body) - (len(b) - maxPushPayload)
		if cut < 0 {
			cut = 0
		}
		for cut > 0 && !utf8.RuneStart(p.Body[cut]) {
			cut--
		}
		p.Body = p.Body[:cut]
	}
}

func pushUrgency(s events.Severity) string {
	switch s {
	case events.Critical:
		return "high"
	case events.Warning:
		return "normal"
	}
	return "low"
}

func sendWebPush(ctx context.Context, env *sendEnv, ch Channel, m Message) error {
	pe := env.push
	if pe == nil {
		return &SendError{Text: "web push is not available", Permanent: true}
	}
	subs, unreadable, err := pe.repo.ListSubscriptions(ctx, pe.db, ch.ID, true)
	if err != nil {
		return &SendError{Text: "cannot read subscriptions"}
	}
	for _, id := range unreadable {
		pe.log.Warn("web push: a subscription cannot be read and is skipped; remove the browser and subscribe it again", "subscription", id)
	}
	if len(subs) == 0 {
		return &SendError{Text: "no browser is subscribed", Permanent: true}
	}
	var keys vapidKeys
	if v := ch.Secrets[FleetVAPIDSecret]; v != "" {
		// A copy of a controller channel: its browsers subscribed with the controller's key, and the push opens
		// the controller's UI.
		if keys, err = vapidFromSecret(v); err != nil {
			return &SendError{Text: "cannot load VAPID key", Permanent: true}
		}
		if pe.fleetPath != nil {
			if p := pe.fleetPath(ctx, m.Path); p != "" {
				m.Path = p
			}
		}
	} else if keys, err = pe.keys(ctx); err != nil {
		return &SendError{Text: "cannot load VAPID key"}
	}
	payload, err := buildPushPayload(m)
	if err != nil {
		return err
	}
	subject := pe.subject(ctx)
	now := env.Now()
	var accepted int
	var last error
	var lastTransient error // last failure that is worth retrying
	fail := func(e error) {
		last = e
		var se *SendError
		if !errors.As(e, &se) || !se.Permanent {
			lastTransient = e
		}
	}
	for _, sub := range subs {
		status, err := pushOne(ctx, env.HTTP, keys, subject, now, sub, payload, m.Severity)
		if err != nil {
			fail(err)
			continue
		}
		switch {
		case status == http.StatusOK || status == http.StatusCreated || status == http.StatusAccepted:
			accepted++
			if err := pe.repo.TouchSubscription(ctx, pe.db, sub.ID, now); err != nil {
				pe.log.Warn("web push: cannot update subscription", "subscription", sub.ID, "error", err)
			}
		case status == http.StatusNotFound || status == http.StatusGone:
			if err := pe.repo.DeleteSubscription(ctx, pe.db, ch.ID, sub.ID); err != nil {
				pe.log.Warn("web push: cannot delete subscription", "subscription", sub.ID, "error", err)
			} else {
				pe.log.Info("web push: subscription expired and removed", "subscription", sub.ID)
			}
			fail(&SendError{Text: "HTTP " + strconv.Itoa(status), Permanent: true})
		default:
			e := statusError(status)
			if e == nil {
				e = &SendError{Text: "HTTP " + strconv.Itoa(status)}
			}
			fail(e)
		}
	}
	if accepted > 0 {
		return nil
	}
	if last == nil {
		last = &SendError{Text: "push failed"}
	}
	if lastTransient != nil {
		return lastTransient // a retry can still reach the subscriptions that failed temporarily
	}
	return last
}

func pushOne(ctx context.Context, c *http.Client, keys vapidKeys, subject string, now time.Time, sub Subscription, payload []byte, sev events.Severity) (int, error) {
	uaPub, err1 := b64.DecodeString(strings.TrimRight(sub.P256DH, "="))
	auth, err2 := b64.DecodeString(strings.TrimRight(sub.Auth, "="))
	if err1 != nil || err2 != nil {
		return 0, &SendError{Text: "invalid subscription", Permanent: true}
	}
	asPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return 0, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return 0, err
	}
	body, err := encryptPayload(payload, uaPub, auth, asPriv, salt)
	if err != nil {
		return 0, &SendError{Text: "invalid subscription", Permanent: true}
	}
	authz, err := vapidAuthorization(sub.Endpoint, keys, subject, now)
	if err != nil {
		return 0, &SendError{Text: "invalid subscription", Permanent: true}
	}
	hdr := http.Header{}
	hdr.Set("Authorization", authz)
	hdr.Set("Content-Encoding", "aes128gcm")
	hdr.Set("TTL", pushDefaultTTL)
	hdr.Set("Urgency", pushUrgency(sev))
	status, _, err := postBody(ctx, c, sub.Endpoint, "application/octet-stream", body, hdr)
	return status, err
}
