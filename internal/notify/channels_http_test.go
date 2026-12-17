package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

func testMessage(sev events.Severity) Message {
	d := sampleData()
	d.Severity = string(sev)
	ty, _ := events.Lookup(events.CertOrderFailed)
	return Message{
		EventType: ty, Severity: sev,
		Title: "Certificate failed", Body: "Order failed\nHosts: Shop\nOpen: https://npme.example.test/certificates",
		URL: "https://npme.example.test/certificates", Path: "/certificates", Tag: "cert.order_failed:abc123", Data: d,
	}
}

func testEnv() *sendEnv { return &sendEnv{HTTP: newHTTPClient(), Now: time.Now} }

func send(t *testing.T, ch Channel, m Message) error {
	t.Helper()
	return senders[ch.Type](context.Background(), testEnv(), ch, m)
}

func wantSendError(t *testing.T, err error, text string, permanent bool) {
	t.Helper()
	var se *SendError
	if !errors.As(err, &se) {
		t.Fatalf("want SendError, got %v", err)
	}
	if !strings.Contains(se.Text, text) || se.Permanent != permanent {
		t.Fatalf("got %+v, want text %q permanent %v", se, text, permanent)
	}
}

func TestHTTPChannels(t *testing.T) {
	t.Run("webhook discord", func(t *testing.T) {
		var got map[string]any
		var hdr http.Header
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hdr = r.Header
			json.NewDecoder(r.Body).Decode(&got)
		}))
		defer srv.Close()
		ch := Channel{Type: "webhook", Config: map[string]string{"format": "discord", "header_name": "X-Key"},
			Secrets: map[string]string{"url": srv.URL + "/hook", "header_value": "fake-header-secret"}}
		if err := send(t, ch, testMessage(events.Warning)); err != nil {
			t.Fatal(err)
		}
		if hdr.Get("Content-Type") != "application/json" || hdr.Get("X-Key") != "fake-header-secret" {
			t.Fatalf("headers: %v", hdr)
		}
		if _, ok := got["embeds"]; !ok {
			t.Fatalf("body: %v", got)
		}
	})

	t.Run("ntfy", func(t *testing.T) {
		var got map[string]any
		var auth, path string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth, path = r.Header.Get("Authorization"), r.URL.Path
			json.NewDecoder(r.Body).Decode(&got)
		}))
		defer srv.Close()
		ch := Channel{Type: "ntfy", Config: map[string]string{"server_url": srv.URL},
			Secrets: map[string]string{"topic": "alerts", "token": "fake-ntfy-token"}}
		if err := send(t, ch, testMessage(events.Critical)); err != nil {
			t.Fatal(err)
		}
		if path != "/" || auth != "Bearer fake-ntfy-token" || got["topic"] != "alerts" || got["priority"] != float64(5) {
			t.Fatalf("path %q auth %q body %v", path, auth, got)
		}
	})

	t.Run("gotify", func(t *testing.T) {
		var got map[string]any
		var key, path string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key, path = r.Header.Get("X-Gotify-Key"), r.URL.Path
			json.NewDecoder(r.Body).Decode(&got)
		}))
		defer srv.Close()
		ch := Channel{Type: "gotify", Config: map[string]string{"server_url": srv.URL}, Secrets: map[string]string{"app_token": "fake-gotify-token"}}
		if err := send(t, ch, testMessage(events.Critical)); err != nil {
			t.Fatal(err)
		}
		click := got["extras"].(map[string]any)["client::notification"].(map[string]any)["click"].(map[string]any)["url"]
		if path != "/message" || key != "fake-gotify-token" || got["priority"] != float64(8) || click != "https://npme.example.test/certificates" {
			t.Fatalf("path %q key %q body %v", path, key, got)
		}
	})

	t.Run("telegram", func(t *testing.T) {
		var got map[string]any
		var path string
		answer, code := `{"ok":true}`, 200
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			json.NewDecoder(r.Body).Decode(&got)
			w.WriteHeader(code)
			io.WriteString(w, answer)
		}))
		defer srv.Close()
		old := telegramBaseURL
		telegramBaseURL = srv.URL
		defer func() { telegramBaseURL = old }()
		ch := Channel{Type: "telegram", Config: map[string]string{"chat_id": "42"}, Secrets: map[string]string{"bot_token": "123:fake-bot-token"}}
		if err := send(t, ch, testMessage(events.Warning)); err != nil {
			t.Fatal(err)
		}
		if path != "/bot123:fake-bot-token/sendMessage" || got["chat_id"] != "42" ||
			got["link_preview_options"].(map[string]any)["is_disabled"] != true {
			t.Fatalf("path %q body %v", path, got)
		}
		answer, code = `{"ok":false,"description":"Bad Request: chat not found"}`, 400
		wantSendError(t, send(t, ch, testMessage(events.Warning)), "Bad Request: chat not found", true)
		answer, code = `{"ok":false,"description":"Too Many Requests: retry later","error_code":429}`, 429
		wantSendError(t, send(t, ch, testMessage(events.Warning)), "retry later", false)
	})

	t.Run("pushover", func(t *testing.T) {
		var form url.Values
		status, answer := 200, `{"status":1}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.ParseForm()
			form = r.PostForm
			w.WriteHeader(status)
			io.WriteString(w, answer)
		}))
		defer srv.Close()
		old := pushoverURL
		pushoverURL = srv.URL
		defer func() { pushoverURL = old }()
		ch := Channel{Type: "pushover", Secrets: map[string]string{"user_key": "fake-user-key", "app_token": "fake-app-token"}}
		if err := send(t, ch, testMessage(events.Info)); err != nil {
			t.Fatal(err)
		}
		if form.Get("priority") != "-1" || form.Get("token") != "fake-app-token" || form.Get("user") != "fake-user-key" {
			t.Fatalf("form: %v", form)
		}
		status, answer = 400, `{"status":0,"errors":["user identifier is invalid"]}`
		wantSendError(t, send(t, ch, testMessage(events.Info)), "user identifier is invalid", true)
	})

	t.Run("redirect not followed", func(t *testing.T) {
		var hits atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
		defer other.Close()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, http.StatusFound)
		}))
		defer srv.Close()
		ch := Channel{Type: "webhook", Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": srv.URL}}
		wantSendError(t, send(t, ch, testMessage(events.Info)), "redirect not followed", false)
		if hits.Load() != 0 {
			t.Fatal("redirect target was contacted")
		}
	})

	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(5 * time.Second):
			case <-release:
			}
		}))
		defer srv.Close()
		defer close(release)
		env := testEnv()
		env.HTTP.Timeout = 500 * time.Millisecond
		ch := Channel{Type: "webhook", Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": srv.URL}}
		start := time.Now()
		err := senders["webhook"](context.Background(), env, ch, testMessage(events.Info))
		wantSendError(t, err, "timeout", false)
		if time.Since(start) > 2*time.Second {
			t.Fatal("too slow")
		}
	})

	t.Run("huge error body", func(t *testing.T) {
		var written atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(500)
			chunk := make([]byte, 64<<10)
			for written.Load() < 10<<20 {
				n, err := w.Write(chunk)
				written.Add(int64(n))
				if err != nil {
					return
				}
			}
		}))
		defer srv.Close()
		ch := Channel{Type: "webhook", Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": srv.URL}}
		err := send(t, ch, testMessage(events.Info))
		wantSendError(t, err, "HTTP 500", false)
		time.Sleep(100 * time.Millisecond)
		if written.Load() >= 10<<20 {
			t.Fatal("handler wrote the whole body")
		}
	})

	t.Run("404 body hidden", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(404)
			io.WriteString(w, "secret-page-content")
		}))
		defer srv.Close()
		ch := Channel{Type: "webhook", Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": srv.URL}}
		err := send(t, ch, testMessage(events.Info))
		wantSendError(t, err, "HTTP 404", true)
		if strings.Contains(err.Error(), "secret-page-content") {
			t.Fatal("body leaked")
		}
	})

	t.Run("unreachable telegram", func(t *testing.T) {
		old := telegramBaseURL
		telegramBaseURL = "http://127.0.0.1:1"
		defer func() { telegramBaseURL = old }()
		ch := Channel{Type: "telegram", Config: map[string]string{"chat_id": "42"}, Secrets: map[string]string{"bot_token": "123:fake-bot-token"}}
		err := send(t, ch, testMessage(events.Info))
		wantSendError(t, err, "connection failed", false)
		if strings.Contains(err.Error(), "fake-bot-token") || strings.Contains(err.Error(), "127.0.0.1") {
			t.Fatalf("leak: %v", err)
		}
	})
}
