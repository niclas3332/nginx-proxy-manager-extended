package analytics

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGeoLookupWithoutDatabase(t *testing.T) {
	g := NewGeoIP()
	if got := g.Lookup(netip.MustParseAddr("1.1.1.1")); got != (Geo{}) {
		t.Fatalf("got %+v", got)
	}
	if err := g.Load(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFallsBackToPreviousMonth(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("x"))
	zw.Close()
	body := buf.Bytes()

	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "-2026-11.mmdb.gz") {
			w.Write(body)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	dir := t.TempDir()
	leftover := filepath.Join(dir, "download-1.tmp") // from an interrupted run
	if err := os.WriteFile(leftover, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	u := &GeoUpdater{
		Dir: dir, Client: srv.Client(), DBIPBase: srv.URL,
		Now:      func() time.Time { return time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) },
		Validate: func(string) error { return nil },
	}
	changed, err := u.Update(context.Background())
	if err != nil || !changed {
		t.Fatalf("first update: changed=%v err=%v", changed, err)
	}
	for _, n := range []string{"city.mmdb", "asn.mmdb"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Fatalf("leftover temp file not removed: %v", err)
	}
	changed, err = u.Update(context.Background())
	if err != nil || changed {
		t.Fatalf("second update: changed=%v err=%v", changed, err)
	}
	for _, p := range []string{"/dbip-city-lite-2026-11.mmdb.gz", "/dbip-asn-lite-2026-11.mmdb.gz"} {
		if hits[p] != 1 {
			t.Fatalf("%s requested %d times", p, hits[p])
		}
	}
}
