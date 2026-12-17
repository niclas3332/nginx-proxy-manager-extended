package notify

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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

// releasesInQueue drains the queue and counts the release events in it.
func releasesInQueue(s *Service) int {
	n := 0
	for {
		select {
		case op := <-s.queue:
			if !op.resolve && op.event.Type == events.ReleaseAvailable {
				n++
			}
		default:
			return n
		}
	}
}

func TestReleaseChecker(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		var (
			mu       sync.Mutex
			requests int
			ua       string
			status   = http.StatusOK
			body     = `{"tag_name":"v0.2.0","html_url":"https://github.com/niclas3332/nginx-proxy-manager-extended/releases/tag/v0.2.0"}`
		)
		gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			requests++
			ua = r.Header.Get("User-Agent")
			if r.URL.Path != "/repos/niclas3332/nginx-proxy-manager-extended/releases/latest" {
				t.Errorf("path = %q", r.URL.Path)
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}))
		defer gh.Close()
		set := func(st int, b string) { mu.Lock(); status, body = st, b; mu.Unlock() }
		count := func() int { mu.Lock(); defer mu.Unlock(); return requests }

		newSvc := func(current string, forcedOff bool) (*Service, *ReleaseChecker) {
			rc := &ReleaseChecker{BaseURL: gh.URL, Repo: "niclas3332/nginx-proxy-manager-extended", Current: current, ForcedOff: forcedOff}
			return New(Options{Store: s, Box: box, Audit: audit.NewLogger(s, time.Now), Release: rc, Version: current,
				Log: slog.New(slog.NewTextHandler(io.Discard, nil))}), rc
		}

		svc, rc := newSvc("v0.1.0", false)
		u, err := rc.Check(ctx, svc)
		if err != nil || !u.Available || !u.Enabled || u.Latest != "v0.2.0" || u.Error != "" {
			t.Fatalf("Check = %+v, %v", u, err)
		}
		if ua != "npme/v0.1.0" {
			t.Errorf("User-Agent = %q", ua)
		}
		if n := releasesInQueue(svc); n != 1 {
			t.Fatalf("events after the first check = %d, want 1", n)
		}
		if _, err := rc.Check(ctx, svc); err != nil {
			t.Fatal(err)
		}
		if n := releasesInQueue(svc); n != 0 {
			t.Errorf("events after the second check = %d, want 0", n)
		}

		// failure: error stored, latest kept
		set(http.StatusForbidden, "")
		u, err = rc.Check(ctx, svc)
		if err == nil || u.Error == "" || u.Latest != "v0.2.0" || !u.Available {
			t.Errorf("403: %+v, %v", u, err)
		}
		if got, _ := svc.UpdateStatus(ctx); got.Error == "" || got.Latest != "v0.2.0" {
			t.Errorf("stored status after 403 = %+v", got)
		}
		set(http.StatusOK, `{"tag_name":"v0.2.0","pad":"`+strings.Repeat("x", 2<<20)+`"}`)
		if u, err = rc.Check(ctx, svc); err == nil || u.Error == "" {
			t.Errorf("2 MiB body: %+v, %v", u, err)
		}
		set(http.StatusOK, `{"tag_name":"latest"}`)
		if _, err = rc.Check(ctx, svc); err == nil {
			t.Error("invalid tag accepted")
		}
		if n := releasesInQueue(svc); n != 0 {
			t.Errorf("events after failures = %d, want 0", n)
		}

		// a main build never compares
		set(http.StatusOK, `{"tag_name":"v0.2.0"}`)
		mainSvc, mainRC := newSvc("main", false)
		if u, err = mainRC.Check(ctx, mainSvc); err != nil || u.Available {
			t.Errorf("main build: %+v, %v", u, err)
		}
		if n := releasesInQueue(mainSvc); n != 0 {
			t.Errorf("main build published %d events", n)
		}

		// forced off: no request
		before := count()
		offSvc, offRC := newSvc("v0.1.0", true)
		if u, err = offRC.Check(ctx, offSvc); err != nil || u.Enabled || !u.ForcedOff {
			t.Errorf("forced off: %+v, %v", u, err)
		}
		if count() != before {
			t.Error("a request reached GitHub although the check is forced off")
		}
	})
}
