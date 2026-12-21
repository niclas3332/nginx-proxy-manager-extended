package cfapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWrites(t *testing.T) {
	const token = "secret-dns-token-123"
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+string(b))
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/dns_records":
			var in map[string]any
			_ = json.Unmarshal(b, &in)
			if in["name"] == "dup.example.com" {
				w.WriteHeader(http.StatusBadRequest)
				// Cloudflare echoes input; a token in its text must never come back
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":81057,"message":"Record exists (` + token + `)"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"r9","type":"A","name":"www.example.com","content":"192.0.2.10","proxied":true,"comment":"npme"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/dns_records/r9":
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"r9","type":"A","name":"www.example.com","content":"192.0.2.10","proxied":true,"comment":"npme","tags":["team:web"]}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/zones/z1/dns_records/r9":
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"r9","type":"A","name":"www.example.com","content":"192.0.2.20","proxied":false,"comment":"npme","tags":["team:web"]}}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/zones/z1/dns_records/r9":
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"r9","type":"A","name":"www.example.com","content":"192.0.2.10","proxied":false}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/zones/z1/dns_records/r9":
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"r9"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	c, err := New(map[string]string{"CF_DNS_API_TOKEN": token}, WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	on, note := true, "npme"
	r, err := c.CreateRecord(ctx, "z1", RecordInput{Type: "A", Name: "www.example.com", Content: "192.0.2.10", TTL: 1, Proxied: &on, Comment: &note})
	if err != nil || r.ID != "r9" || !r.Proxied || r.Comment != "npme" {
		t.Fatalf("CreateRecord = %+v, %v", r, err)
	}
	off := false
	r, err = c.UpdateRecord(ctx, "z1", "r9", RecordInput{Type: "A", Name: "www.example.com", Content: "192.0.2.20", TTL: 1, Proxied: &off, Comment: &note, Tags: []string{"team:web"}})
	if err != nil || r.Content != "192.0.2.20" || len(r.Tags) != 1 {
		t.Fatalf("UpdateRecord = %+v, %v", r, err)
	}
	// an update reads the record, then overwrites the whole record (PUT), so a type change works and the comment and
	// tags are sent along
	if !strings.HasPrefix(got[1], "GET ") || !strings.HasPrefix(got[2], "PUT ") || !strings.Contains(got[2], `"type":"A"`) ||
		!strings.Contains(got[2], `"comment":"npme"`) || !strings.Contains(got[2], `"tags":["team:web"]`) {
		t.Fatalf("UpdateRecord sent %q", got[1:3])
	}
	r, err = c.SetProxied(ctx, "z1", "r9", false)
	if err != nil || r.Proxied {
		t.Fatalf("SetProxied = %+v, %v", r, err)
	}
	if !strings.HasPrefix(got[3], "PATCH ") || !strings.Contains(got[3], `{"proxied":false}`) {
		t.Fatalf("SetProxied sent %q", got[3])
	}
	if err := c.DeleteRecord(ctx, "z1", "r9"); err != nil {
		t.Fatalf("DeleteRecord = %v", err)
	}
	if err := c.DeleteRecord(ctx, "z1", "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteRecord missing = %v, want ErrNotFound", err)
	}
	if err := c.DeleteRecord(ctx, "z1", "../x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteRecord bad id = %v, want ErrNotFound", err)
	}

	_, err = c.CreateRecord(ctx, "z1", RecordInput{Type: "A", Name: "dup.example.com", Content: "192.0.2.10", TTL: 1})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != 81057 || ae.Status != http.StatusBadRequest {
		t.Fatalf("CreateRecord dup = %v", err)
	}
	if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), srv.URL) || !strings.Contains(err.Error(), "Record exists (***)") {
		t.Fatalf("error not scrubbed: %q", err.Error())
	}
}

// TestUpdateKeepsSettings: the PUT of an update sends the stored settings, tags and comment back unless the input
// sets them; flatten_cname is dropped when the record stops being a CNAME.
func TestUpdateKeepsSettings(t *testing.T) {
	var put map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"r1","type":"CNAME","name":"app.example.com","content":"origin.example.net",` +
				`"comment":"by hand","tags":["owner:ops"],"settings":{"flatten_cname":true,"ipv4_only":true}}}`))
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			put = nil
			_ = json.Unmarshal(b, &put)
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"r1"}}`))
		}
	}))
	defer srv.Close()
	c, err := New(map[string]string{"CF_DNS_API_TOKEN": "secret-dns-token-123"}, WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.UpdateRecord(ctx, "z1", "r1", RecordInput{Type: "CNAME", Name: "app.example.com", Content: "other.example.net", TTL: 1}); err != nil {
		t.Fatal(err)
	}
	if string(put["comment"]) != `"by hand"` || string(put["tags"]) != `["owner:ops"]` || string(put["settings"]) != `{"flatten_cname":true,"ipv4_only":true}` {
		t.Fatalf("CNAME update sent %s", put)
	}
	note := "npme:local:h1"
	if _, err := c.UpdateRecord(ctx, "z1", "r1", RecordInput{Type: "A", Name: "app.example.com", Content: "192.0.2.10", TTL: 1, Comment: &note}); err != nil {
		t.Fatal(err)
	}
	if string(put["comment"]) != `"npme:local:h1"` || string(put["tags"]) != `["owner:ops"]` || string(put["settings"]) != `{"ipv4_only":true}` {
		t.Fatalf("type change sent %s", put)
	}
}

func TestZoneCandidates(t *testing.T) {
	got := strings.Join(ZoneCandidates("*.a.dev.Example.co.uk."), ",")
	if got != "a.dev.example.co.uk,dev.example.co.uk,example.co.uk" {
		t.Fatalf("ZoneCandidates = %s", got)
	}
	if len(ZoneCandidates("localhost")) != 0 || len(ZoneCandidates("co.uk")) != 0 {
		t.Fatal("no registrable domain: want no candidates")
	}
}

// TestSetComment: a marker rewrite is a PATCH of the comment only (content, proxied, TTL, tags and settings stay).
func TestSetComment(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.Path + " " + string(b)
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"r1","comment":"npme:0123456789abcdef:h1"}}`))
	}))
	defer srv.Close()
	c, err := New(map[string]string{"CF_DNS_API_TOKEN": "secret-dns-token-123"}, WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetComment(context.Background(), "z1", "r1", "npme:0123456789abcdef:h1"); err != nil {
		t.Fatal(err)
	}
	if got != `PATCH /zones/z1/dns_records/r1 {"comment":"npme:0123456789abcdef:h1"}` {
		t.Fatalf("SetComment sent %q", got)
	}
}
