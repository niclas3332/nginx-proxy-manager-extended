package proxy

import (
	"context"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// The fleet default of a managed instance: used with mode fleet (sites by name), its own setting with mode own; a
// site of that name missing here gives the fallback; a site created later re-renders through RunResponses; the
// controller shares its own setting with sites by name.
func TestFleetResponses(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, ap, _ := setup(t, s)
		if err := svc.LoadResponses(ctx); err != nil {
			t.Fatal(err)
		}
		fleet := &hosts.Responses{Blocked: hosts.Response{Kind: hosts.ResponseSite, Status: 403, SiteName: "sorry"},
			Limited: hosts.Response{Kind: hosts.ResponseStatus, Status: 503, Body: hosts.ResponseBodyPage}}
		svc.SetFleetResponses(fleet, "ctrl")
		v, err := svc.ResponseSettings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if v.Source != hosts.ResponseModeFleet || v.Controller != "ctrl" || !v.BlockedFallback || v.InUse.Blocked.Status != 403 ||
			v.InUse.Blocked.Kind != hosts.ResponseStatus || v.InUse.Limited.Status != 503 {
			t.Fatalf("fleet default without the site: %+v", v)
		}
		if err := svc.Apply(ctx); err != nil {
			t.Fatal(err)
		}
		if ap.last.Responses.Blocked.SiteName != "sorry" {
			t.Fatalf("render state %+v", ap.last.Responses)
		}
		// the site appears: ApplyResponses renders again (nothing changes without it)
		before := ap.prepared
		if err := svc.ApplyResponses(ctx); err != nil || ap.prepared != before {
			t.Fatalf("no change rendered again: %v %d", err, ap.prepared-before)
		}
		if _, err := s.DB.ExecContext(ctx, s.Rebind("INSERT INTO sites (id, name, keep_versions, active_version_id, previous_version_id, next_number, created_at, updated_at) VALUES (?, ?, 5, '', '', 1, 0, 0)"),
			"site1", "sorry"); err != nil {
			t.Fatal(err)
		}
		if err := svc.ApplyResponses(ctx); err != nil || ap.prepared != before+1 {
			t.Fatalf("a new site is not rendered: %v", err)
		}
		if v, _ = svc.ResponseSettings(ctx); v.BlockedFallback || v.InUse.Blocked.SiteID != "site1" {
			t.Fatalf("with the site: %+v", v)
		}

		// mode own wins over the fleet default; the shared form names the site
		own := hosts.ResponseSettings{Mode: hosts.ResponseModeOwn, Responses: hosts.Responses{
			Blocked: hosts.Response{Kind: hosts.ResponseSite, SiteID: "site1"}, Limited: hosts.Response{Kind: hosts.ResponseClose}}}
		if v, err = svc.UpdateResponseSettings(ctx, actor, own, false); err != nil || v.Source != hosts.ResponseModeOwn ||
			v.InUse.Limited.Kind != hosts.ResponseClose || v.InUse.Blocked.Status != 403 {
			t.Fatalf("own: %+v %v", v, err)
		}
		shared, err := svc.SharedResponses(ctx)
		if err != nil || shared.Blocked.SiteName != "sorry" || shared.Blocked.SiteID != "" {
			t.Fatalf("shared %+v %v", shared, err)
		}
		// stored: a new service reads it back
		svc2, _, _ := setup(t, s)
		if err := svc2.LoadResponses(ctx); err != nil {
			t.Fatal(err)
		}
		if v, _ := svc2.ResponseSettings(ctx); v.Settings.Mode != hosts.ResponseModeOwn || v.Settings.Blocked.SiteID != "site1" {
			t.Fatalf("stored %+v", v.Settings)
		}
	})
}
