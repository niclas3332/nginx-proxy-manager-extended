package configdoc

import (
	"context"
	"testing"
)

// An import never changes a copy shared by the fleet controller: an update is blocked fleet_managed, an unchanged copy
// is not blocked, and a host may still use the copy.
func TestPlanFleetManaged(t *testing.T) {
	src := fixture(t)
	cur := src.current()
	cur.CredentialValues = func(string) (map[string]string, error) {
		return map[string]string{"CF_DNS_API_TOKEN": secretValue}, nil
	}
	cur.Managed = func(kind, id string) bool {
		return kind == KindAccessList && id == idListStaff || kind == KindDNSCredential && id == idCred
	}

	plan, _, err := BuildPlan(export(t, src, ExportOptions{Secrets: true}), cur)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Blocked {
		t.Fatalf("unchanged copies are blocked: %+v", plan.Items)
	}

	d := Doc{APIVersion: APIVersion, Kind: KindConfig,
		AccessLists: []AccessList{{Name: "staff", Satisfy: "all", Users: []AccessUser{{Username: "alice"}}}},
		DNSCredentials: []DNSCredential{{Name: "cloudflare-main", Provider: "cloudflare",
			Values: map[string]string{"CF_DNS_API_TOKEN": "another-token"}}},
		Hosts: []Host{{Name: "new", Kind: "proxy", Domains: []string{"new.example.com"},
			Proxy:   &ProxyConfig{Scheme: "http", ForwardHost: "app", ForwardPort: 80},
			Network: NetworkPolicy{Mode: "everyone"}, AccessList: "staff"}},
	}
	plan, ch, err := BuildPlan(d, cur)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Item{}
	for _, it := range plan.Items {
		got[it.Kind+"/"+it.Name] = it
	}
	for _, key := range []string{"access_list/staff", "dns_credential/cloudflare-main"} {
		it := got[key]
		if it.Status != StatusBlocked || len(it.Messages) != 1 || it.Messages[0].Code != "fleet_managed" {
			t.Errorf("%s: %+v", key, it)
		}
	}
	if len(ch.Batch.Update.AccessLists) != 0 || len(ch.UpdateCredentials) != 0 {
		t.Errorf("changes update a copy: %+v %+v", ch.Batch.Update.AccessLists, ch.UpdateCredentials)
	}
	if it := got["host/new"]; it.Status != StatusNew || len(ch.Batch.Hosts) != 1 || ch.Batch.Hosts[0].AccessListID != idListStaff {
		t.Errorf("host on the copy: %+v %+v", it, ch.Batch.Hosts)
	}
}

// A status page entry of another instance exports as instance + monitor names and imports by those names with the
// warning remote_monitor_later; the same page again is unchanged.
func TestStatusPageRemoteEntry(t *testing.T) {
	stored := []any{}
	page := map[string]any{"id": "sp-1", "name": "public", "host_id": "", "title": "Status", "description": "", "history_days": 90,
		"hide_paused": false, "monitors": []any{
			map[string]any{"monitor_id": "m-ctl", "label": "Web shop", "instance": "controller", "instance_name": "ctl",
				"monitor_name": "Shop", "fetched_at": "2026-12-20T10:00:00Z", "error": "instance_offline"},
			map[string]any{"monitor_id": "", "label": "Unresolved", "instance": "i-9", "monitor_name": ""},
		}}
	r := &fakeREST{
		fields: map[string][]string{opUpdateStatusPage: {"name", "host_id", "title", "description", "history_days", "hide_paused", "monitors"}},
		ops: map[string]func(map[string]string, any) (any, error){
			"list-uptime-monitors": func(map[string]string, any) (any, error) { return map[string]any{"monitors": []any{}}, nil },
			"list-status-pages": func(map[string]string, any) (any, error) {
				return map[string]any{"status_pages": stored}, nil
			},
		},
	}
	stored = []any{page}
	var d Doc
	if err := exportUptime(context.Background(), &Exporter{REST: r, Names: NewNames()}, &d); err != nil {
		t.Fatal(err)
	}
	if d.Uptime == nil || len(d.Uptime.StatusPages) != 1 || len(*d.Uptime.StatusPages[0].Monitors) != 1 ||
		(*d.Uptime.StatusPages[0].Monitors)[0] != (StatusPageMonitor{Instance: "ctl", Monitor: "Shop", Label: "Web shop"}) || len(d.Skipped) != 1 {
		t.Fatalf("export: %+v skipped %v", d.Uptime, d.Skipped)
	}
	d.APIVersion, d.Kind = APIVersion, KindConfig
	b, err := Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if d, err = Parse(b); err != nil {
		t.Fatalf("parse:\n%s\n%v", b, err)
	}

	plan := func() *Planner {
		t.Helper()
		p := &Planner{REST: r, Names: NewNames(), Stage: StageUptime}
		if err := planUptime(context.Background(), p, d); err != nil {
			t.Fatal(err)
		}
		p.finish()
		return p
	}
	stored = []any{} // a new instance: the page is created with the names
	p := plan()
	it := p.items[0]
	if it.Status != StatusNew || len(it.Messages) != 1 || it.Messages[0].Code != "remote_monitor_later" || it.Messages[0].Severity != SeverityWarning || len(p.queue) != 1 {
		t.Fatalf("plan: %+v, %d operations", it, len(p.queue))
	}
	body, _ := p.queue[0].body.(map[string]any)
	if got := canonical(body["monitors"]); got != `[{"instance_name":"ctl","label":"Web shop","monitor_name":"Shop"}]` {
		t.Fatalf("create body monitors: %s", got)
	}

	page["monitors"] = page["monitors"].([]any)[:1]
	stored = []any{page} // stored with the IDs the feeder resolved: nothing to change
	if p = plan(); p.items[0].Status != StatusUnchanged || len(p.queue) != 0 {
		t.Fatalf("plan against the stored page: %+v, %d operations", p.items[0], len(p.queue))
	}
}

// A monitor that checks from other instances imports on an instance that is not a fleet controller as a local
// monitor with the warning check_from_local (final review Minor 3).
func TestCheckFromImportedLocal(t *testing.T) {
	r := &fakeREST{ops: map[string]func(map[string]string, any) (any, error){
		"list-uptime-monitors": func(map[string]string, any) (any, error) { return map[string]any{"monitors": []any{}}, nil },
		"list-status-pages":    func(map[string]string, any) (any, error) { return map[string]any{"status_pages": []any{}}, nil },
		"list-fleet-instances": func(map[string]string, any) (any, error) {
			return map[string]any{"role": "off", "instances": []any{}}, nil
		},
	}}
	d := Doc{Uptime: &Uptime{Monitors: []Monitor{{Name: "multi", Body: map[string]any{"type": "http",
		"http": map[string]any{"url": "https://shop.example.test/"}, "check_from": map[string]any{"mode": "all"}, "down_rule": "majority"}}}}}
	p := &Planner{REST: r, Names: NewNames(), Stage: StageUptime}
	if err := planUptime(context.Background(), p, d); err != nil {
		t.Fatal(err)
	}
	p.finish()
	it := p.items[0]
	if it.Status != StatusNew || len(it.Messages) != 1 || it.Messages[0].Code != "check_from_local" || len(p.queue) != 1 {
		t.Fatalf("plan: %+v, %d operations", it, len(p.queue))
	}
	body, _ := p.queue[0].body.(map[string]any)
	if got := canonical(body["check_from"]); got != `{"mode":"local"}` || body["down_rule"] != "all" {
		t.Fatalf("create body: %v", body)
	}
}
