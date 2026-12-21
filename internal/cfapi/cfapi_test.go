package cfapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") == "Bearer bad":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"token bad"}]}`))
		case r.URL.Path == "/zones" && r.Header.Get("Authorization") == "Bearer zone-tok":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1","name":"example.com"}]}`))
		case r.URL.Path == "/zones/z1/dns_records" && r.Header.Get("Authorization") == "Bearer dns-tok":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"r1","type":"A","name":"www.example.com","content":"192.0.2.10","proxied":true},` +
				`{"id":"r2","type":"A","name":"other.example.com","content":"192.0.2.11"}],"result_info":{"page":1,"total_pages":1}}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	ctx := context.Background()

	if _, err := New(map[string]string{"CF_API_EMAIL": "a@example.com"}); !errors.Is(err, ErrNoLogin) {
		t.Fatalf("New without login = %v, want ErrNoLogin", err)
	}
	c, err := New(map[string]string{"CF_DNS_API_TOKEN": "dns-tok", "CF_ZONE_API_TOKEN": "zone-tok"}, WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	z, err := c.ZoneByName(ctx, "Example.com.")
	if err != nil || z.ID != "z1" {
		t.Fatalf("ZoneByName = %+v, %v", z, err)
	}
	recs, err := c.ListRecords(ctx, z.ID, "www.example.com")
	if err != nil || len(recs) != 1 || recs[0].Content != "192.0.2.10" || !recs[0].Proxied {
		t.Fatalf("ListRecords = %+v, %v", recs, err)
	}
	if _, err := c.ZoneByName(ctx, "example.org"); err == nil {
		t.Fatal("unknown zone: want an error")
	}

	bad, _ := New(map[string]string{"CF_DNS_API_TOKEN": "bad"}, WithBaseURL(srv.URL))
	_, err = bad.ZoneByName(ctx, "example.com")
	if !errors.Is(err, ErrRefused) || strings.Contains(err.Error(), "bad") || strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("refused = %v", err)
	}
}

// A list longer than npme reads is an error, never a cut list.
func TestListTooLong(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/zones" {
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1","name":"example.com"}],"result_info":{"total_pages":25}}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"r1","type":"A","name":"a.example.com","content":"192.0.2.1"}],"result_info":{"total_pages":21}}`))
	}))
	defer srv.Close()
	c, err := New(map[string]string{"CF_DNS_API_TOKEN": "tok"}, WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListZones(context.Background()); !errors.Is(err, ErrTooManyZones) {
		t.Errorf("ListZones = %v, want ErrTooManyZones", err)
	}
	if _, err := c.ListRecords(context.Background(), "z1", ""); !errors.Is(err, ErrTooManyRecords) {
		t.Errorf("ListRecords = %v, want ErrTooManyRecords", err)
	}
}
