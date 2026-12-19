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
