package fleet_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

func TestControllerHandlerETag(t *testing.T) {
	var sawCache string
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawCache = r.Header.Get("X-NPME-Fleet-Cache")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"hosts":[]}`))
	})
	h := fleet.ControllerHandler(api, http.NotFoundHandler(),
		func(*http.Request, string, []authz.Scope) (authz.Principal, error) {
			return authz.Principal{Kind: authz.PrincipalFleet}, nil
		},
		func(ctx context.Context, _ authz.Principal) context.Context { return ctx })
	get := func(hdr map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := get(map[string]string{"X-NPME-Fleet-Cache": "1"})
	etag := w.Header().Get("ETag")
	if w.Code != http.StatusOK || !regexp.MustCompile(`^"[0-9a-f]{32}"$`).MatchString(etag) || w.Body.String() != `{"hosts":[]}` {
		t.Fatalf("first: %d %q %q", w.Code, etag, w.Body.String())
	}
	if sawCache != "" {
		t.Fatal("the cache header reached the API handler")
	}
	w = get(map[string]string{"X-NPME-Fleet-Cache": "1", "If-None-Match": etag})
	if w.Code != http.StatusNotModified || w.Body.Len() != 0 {
		t.Fatalf("second: %d %q", w.Code, w.Body.String())
	}
	w = get(nil)
	if w.Code != http.StatusOK || w.Header().Get("ETag") != "" {
		t.Fatalf("without the cache header: %d %q", w.Code, w.Header().Get("ETag"))
	}
}
