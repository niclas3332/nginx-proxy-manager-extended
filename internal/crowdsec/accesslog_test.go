package crowdsec

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
)

func TestFormatAccessLine(t *testing.T) {
	ts := time.Date(2026, 12, 18, 10, 0, 5, 0, time.UTC).UnixMilli()
	r := &analytics.Request{TS: ts, Domain: "Shop.Example.com", Method: "GET", Path: "/wp-login.php", Query: "a=1",
		Proto: "HTTP/2.0", Status: 404, BytesOut: 153, IP: netip.MustParseAddr("203.0.113.9"),
		UA: `Mozilla/5.0 "x"`, Referrer: ""}
	want := `shop.example.com 203.0.113.9 - - [18/Dec/2026:10:00:05 +0000] "GET /wp-login.php?a=1 HTTP/2.0" 404 153 "-" "Mozilla/5.0 \x22x\x22"` + "\n"
	if got := FormatAccessLine(r); got != want {
		t.Fatalf("line\n got %q\nwant %q", got, want)
	}
	// no host: the line starts with the address (plain combined format)
	r.Domain = ""
	if got := FormatAccessLine(r); got[:12] != "203.0.113.9 " {
		t.Fatalf("line without host = %q", got)
	}
}

func TestAccessLogRotates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "logs", "access.log")
	l := NewAccessLog(path, nil, nil)
	l.SetEnabled(true)
	// pre-fill the file to just below the limit, so the next line rotates it
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, accessLogMax-10), 0o640); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	l.Observe(&analytics.Request{TS: time.Now().UnixMilli(), Domain: "example.com", Method: "GET", Path: "/", Status: 200,
		IP: netip.MustParseAddr("192.0.2.1")})
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	if fi, err := os.Stat(path + ".1"); err != nil || fi.Size() != accessLogMax-10 {
		t.Fatalf("rotated file: %v %v", fi, err)
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 || b[0] != 'e' {
		t.Fatalf("new file = %q, %v", b, err)
	}
}
