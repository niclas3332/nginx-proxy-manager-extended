package configdoc

import (
	"context"
	"testing"
)

func TestManagedMonitorLater(t *testing.T) {
	r := &fakeREST{
		fields: map[string][]string{opUpdateMonitor: {"name", "type", "enabled", "host_id", "interval_seconds", "timeout_seconds",
			"failure_threshold", "severity", "http", "tcp", "ping", "cert", "passive"}},
		ops: map[string]func(map[string]string, any) (any, error){
			"list-uptime-monitors": func(map[string]string, any) (any, error) {
				return map[string]any{"monitors": []any{map[string]any{
					"id": "m-shop", "name": "shop", "type": "http", "enabled": true, "host_id": "h-shop", "managed": "http",
					"interval_seconds": 60, "timeout_seconds": 10, "failure_threshold": 3, "severity": "warning",
					"http": map[string]any{"url": "http://app:8080/", "method": "GET", "expected_status": "100-499",
						"follow_redirects": false, "verify_tls": false, "host_header": "shop.example.test"},
				}}}, nil
			},
			"list-status-pages": func(map[string]string, any) (any, error) { return map[string]any{"status_pages": []any{}}, nil },
		},
	}
	names := NewNames()
	names.Add(KindHost, "h-shop", "shop")
	names.AddPending(KindHost, "api") // a host the same import creates
	doc := Doc{Uptime: &Uptime{Monitors: []Monitor{
		{Name: "api", Host: new("api"), Managed: "http", Body: map[string]any{"interval_seconds": 120}},
		{Name: "shop", Host: new("shop"), Managed: "http", Body: map[string]any{"enabled": false, "interval_seconds": 120, "type": "tcp",
			"http": map[string]any{"url": "http://other.example.test/", "expected_status": "200-299"}}},
	}}}
	p := &Planner{REST: r, Names: names, Stage: StageUptime}
	if err := planUptime(context.Background(), p, doc); err != nil {
		t.Fatal(err)
	}
	p.finish()

	later, shop := p.items[0], p.items[1]
	if later.Status != StatusUnchanged || len(later.Messages) != 1 || later.Messages[0].Code != "managed_monitor_later" ||
		later.Messages[0].Severity != SeverityWarning {
		t.Fatalf("managed monitor of a new host: %+v", later)
	}
	if shop.Status != StatusUpdate || shop.ExistingID != "m-shop" || len(p.queue) != 2 {
		t.Fatalf("managed monitor of a stored host: %+v, %d operations", shop, len(p.queue))
	}
	upd, pause := p.queue[0], p.queue[1]
	body, _ := upd.body.(map[string]any)
	h, _ := body["http"].(map[string]any)
	if upd.op != opUpdateMonitor || upd.params["id"] != "m-shop" || body["type"] != "http" || body["enabled"] != true ||
		canonical(body["interval_seconds"]) != "120" || h["url"] != "http://app:8080/" || h["expected_status"] != "200-299" {
		t.Fatalf("update of the default check: %s %v %v", upd.op, upd.params, body)
	}
	if pause.op != "pause-uptime-monitor" || pause.params["id"] != "m-shop" {
		t.Fatalf("enabled false: %s %v", pause.op, pause.params)
	}
}
