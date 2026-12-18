package crowdsec

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testKey = "fake-bouncer-key-0123456789"

func TestClient(t *testing.T) {
	ctx := context.Background()
	var handler http.HandlerFunc
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler(w, r) }))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL + "/", Key: testKey, Version: "v1.2.3", Origins: []string{"CAPI", "cscli"}}

	checkErr := func(name string, err error, class string) {
		t.Helper()
		if err == nil || ErrorClass(err) != class {
			t.Fatalf("%s: err %v, class %q, want %q", name, err, ErrorClass(err), class)
		}
		if strings.Contains(err.Error(), testKey) {
			t.Fatalf("%s: the key is in the error: %v", name, err)
		}
	}

	t.Run("request and empty answer", func(t *testing.T) {
		var query, key, ua, path string
		handler = func(w http.ResponseWriter, r *http.Request) {
			path, query, key, ua = r.URL.Path, r.URL.RawQuery, r.Header.Get("X-Api-Key"), r.Header.Get("User-Agent")
			io.WriteString(w, `{"new":null,"deleted":null}`)
		}
		s, err := c.Stream(ctx, true)
		if err != nil || len(s.New) != 0 || len(s.Deleted) != 0 {
			t.Fatalf("%+v %v", s, err)
		}
		if path != "/v1/decisions/stream" || query != "startup=true&scopes=ip,range&origins=CAPI,cscli" || key != testKey || ua != "npme-bouncer/v1.2.3" {
			t.Fatalf("path %q query %q key %q ua %q", path, query, key, ua)
		}
	})

	t.Run("mixed decisions", func(t *testing.T) {
		handler = func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"new":[
				{"id":1,"origin":"CAPI","scenario":"ssh-bf","scope":"Ip","type":"ban","value":"192.0.2.7","duration":"3h59m"},
				{"id":2,"origin":"cscli","scenario":"manual","scope":"ip","type":"ban","value":"2001:db8::1","duration":"10m","extra":true},
				{"id":3,"origin":"lists","scenario":"list","scope":"Range","type":"ban","value":"198.51.100.0/30","duration":"1h"}
			],"deleted":[{"id":9,"scope":"Ip","type":"ban","value":"192.0.2.9","duration":"-1s"}]}`)
		}
		s, err := c.Stream(ctx, false)
		if err != nil || len(s.New) != 3 || len(s.Deleted) != 1 {
			t.Fatalf("%+v %v", s, err)
		}
		if s.New[0] != (Decision{1, "CAPI", "ssh-bf", "Ip", "ban", "192.0.2.7", "3h59m"}) || s.New[1].Scope != "ip" ||
			s.New[2].Scope != "Range" || s.New[2].Value != "198.51.100.0/30" || s.Deleted[0].ID != 9 {
			t.Fatalf("%+v", s)
		}
	})

	t.Run("key rejected", func(t *testing.T) {
		handler = func(w http.ResponseWriter, r *http.Request) { http.Error(w, `{"message":"access forbidden"}`, 403) }
		_, err := c.Stream(ctx, true)
		if !errors.Is(err, ErrKeyRejected) {
			t.Fatalf("%v", err)
		}
		checkErr("403", err, "bouncer key rejected")
	})

	t.Run("redirect", func(t *testing.T) {
		handler = func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://example.test/", http.StatusFound)
		}
		_, err := c.Stream(ctx, true)
		checkErr("302", err, "redirect not followed")
	})

	t.Run("status and invalid", func(t *testing.T) {
		handler = func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x "+testKey, 500) }
		_, err := c.Stream(ctx, true)
		checkErr("500", err, "HTTP 500")
		handler = func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"new":[{"id":"x"}]}`) }
		_, err = c.Stream(ctx, true)
		checkErr("bad type", err, "invalid response")
		handler = func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"new":[]} trailing`) }
		_, err = c.Stream(ctx, true)
		checkErr("trailing", err, "invalid response")
		handler = func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{}`) }
		_, err = c.Stream(ctx, true)
		checkErr("no keys", err, "invalid response")
	})

	t.Run("too large", func(t *testing.T) {
		handler = func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"new":[`)
			entry := `{"id":1,"origin":"CAPI","scenario":"` + strings.Repeat("a", 1000) + `","scope":"Ip","type":"ban","value":"192.0.2.1","duration":"1h"},`
			chunk := strings.Repeat(entry, 1024) // ≈ 1.1 MiB
			for range 65 {
				if _, err := io.WriteString(w, chunk); err != nil {
					return
				}
			}
			io.WriteString(w, `{"id":2}],"deleted":null}`)
		}
		_, err := c.Stream(ctx, true)
		checkErr("65 MiB", err, "response too large")
	})

	t.Run("check", func(t *testing.T) {
		var query string
		handler = func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.Path + "?" + r.URL.RawQuery
			io.WriteString(w, "null")
		}
		if err := c.Check(ctx); err != nil || query != "/v1/decisions?ip=192.0.2.1" {
			t.Fatalf("%v %q", err, query)
		}
		srv.Close()
		checkErr("down", c.Check(ctx), "connection failed")
	})
}

// TestStreamEmptyDelta: a delta answer without changes may be {}, a startup answer may not (it would empty the
// blocks).
func TestStreamEmptyDelta(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{}`) }))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Key: testKey, Version: "test"}
	if s, err := c.Stream(context.Background(), false); err != nil || len(s.New) != 0 || len(s.Deleted) != 0 {
		t.Fatalf("delta {}: %+v %v", s, err)
	}
	if _, err := c.Stream(context.Background(), true); ErrorClass(err) != "invalid response" {
		t.Fatalf("startup {}: %v", err)
	}
}
