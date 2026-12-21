package fleet_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

func TestNoticesDebounce(t *testing.T) {
	n := fleet.NewNotices(50 * time.Millisecond)
	n.Mark("b")
	time.Sleep(10 * time.Millisecond)
	n.Mark("a", "b")
	select {
	case <-n.C():
	case <-time.After(time.Second):
		t.Fatal("no signal")
	}
	if got := n.Take(); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("take: %v", got)
	}
	if got := n.Take(); len(got) != 0 {
		t.Fatalf("second take: %v", got)
	}
	select {
	case <-n.C():
		t.Fatal("second signal for one burst")
	case <-time.After(120 * time.Millisecond):
	}
}

func TestNoticesMiddleware(t *testing.T) {
	n := fleet.NewNotices(time.Millisecond)
	status := http.StatusCreated
	h := n.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	run := func(method string) []string {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/api/v1/hosts", nil))
		return n.Take()
	}
	if got := run(http.MethodPost); !slices.Contains(got, "list-hosts") {
		t.Fatalf("201: %v", got)
	}
	status = http.StatusUnprocessableEntity
	if got := run(http.MethodPost); len(got) != 0 {
		t.Fatalf("422: %v", got)
	}
	status = http.StatusOK
	if got := run(http.MethodGet); len(got) != 0 {
		t.Fatalf("GET: %v", got)
	}
}

// TestNoticesAnyWrite (review I3): every successful write marks NoticeAnyWrite, also one that changes no cached list
// (settings), so the controller asks the instance again for its live answers; dry runs, reads with a body and the
// fleet live calls do not.
func TestNoticesAnyWrite(t *testing.T) {
	n := fleet.NewNotices(time.Millisecond)
	h := n.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	run := func(method, target string) []string {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, target, nil))
		return n.Take()
	}
	for _, target := range []string{"/api/v1/settings/analytics", "/api/v1/tokens", "/api/v1/backups", "/api/v1/hosts"} {
		if got := run(http.MethodPut, target); !slices.Contains(got, fleet.NoticeAnyWrite) {
			t.Fatalf("%s: %v", target, got)
		}
	}
	for _, target := range []string{"/api/v1/settings/analytics?dry_run=true", "/api/v1/scanner/check", "/api/v1/fleet/live/check-ip-blocks"} {
		if got := run(http.MethodPost, target); slices.Contains(got, fleet.NoticeAnyWrite) {
			t.Fatalf("%s: %v", target, got)
		}
	}
}
