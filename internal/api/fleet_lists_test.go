package api

import (
	"encoding/json"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

// TestFleetOpsMatchOpenAPI: every cached and live fleet operation names a GET operation of this API at exactly its
// path, so a renamed or moved operation fails here and not on a remote instance.
func TestFleetOpsMatchOpenAPI(t *testing.T) {
	_, a := New(Deps{})
	oapi := a.OpenAPI()
	check := func(id, path string) {
		item := oapi.Paths[path]
		if item == nil || item.Get == nil || item.Get.OperationID != id {
			t.Errorf("%s: no GET operation at %s", id, path)
		}
	}
	for _, op := range fleet.CachedOps {
		check(op.ID, op.Path)
	}
	for _, op := range fleet.LiveOps {
		check(op.ID, op.Path)
	}
}

func TestFleetListLocalOnlyWithoutController(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	rec := f.do("GET", "/api/v1/fleet/lists/list-hosts", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Instances []struct {
			ID, State string
			FetchedAt string `json:"fetched_at"`
			Body      map[string]json.RawMessage
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Instances) != 1 || out.Instances[0].ID != "local" || out.Instances[0].State != "online" ||
		out.Instances[0].FetchedAt == "" || out.Instances[0].Body["hosts"] == nil {
		t.Fatalf("answer %s", rec.Body)
	}
	if rec := f.do("GET", "/api/v1/fleet/lists/list-tokens", "", nil, cookie); rec.Code != 404 || decode(t, rec)["code"] != "not_found" {
		t.Fatalf("unknown operation: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("GET", "/api/v1/fleet/live/list-audit?cursors=[1]", "", nil, cookie); rec.Code != 422 || decode(t, rec)["code"] != "invalid_input" {
		t.Fatalf("bad cursors: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", "/api/v1/fleet/live/list-audit?limit=1", "", nil, cookie)
	if rec.Code != 200 || len(decode(t, rec)["instances"].([]any)) != 1 {
		t.Fatalf("live: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", "/api/v1/fleet/instances", "", nil, cookie)
	if body := decode(t, rec); rec.Code != 200 || body["role"] != "off" || len(body["instances"].([]any)) != 0 {
		t.Fatalf("instances: %d %s", rec.Code, rec.Body)
	}
}
