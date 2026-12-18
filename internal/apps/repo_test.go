package apps

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

var testNow = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func TestAppsRepo(t *testing.T) {
	testConfigAndEnv(t)
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		r := NewRepo(s, box, func() time.Time { return testNow })
		db := s.DB

		newApp := func(name string, env []EnvVar) *App {
			a := &App{Name: name, Runtime: RuntimeNode, RuntimeVersion: "24.11.0", Config: DefaultConfig(RuntimeNode), Env: env}
			if err := a.Config.Normalize(RuntimeNode, 8081); err != nil {
				t.Fatal(err)
			}
			if err := r.Insert(ctx, db, a); err != nil {
				t.Fatal(err)
			}
			return a
		}

		shop := newApp("shop", nil)
		blog := newApp("blog", nil)
		if shop.UID != 200001 || blog.UID != 200002 {
			t.Fatalf("uids: %d %d", shop.UID, blog.UID)
		}
		if err := r.Insert(ctx, db, &App{Name: "shop", Runtime: RuntimeNode, Config: DefaultConfig(RuntimeNode)}); !errors.Is(err, ErrNameTaken) {
			t.Fatalf("duplicate name: %v", err)
		}
		if err := r.Delete(ctx, db, shop.ID); err != nil {
			t.Fatal(err)
		}
		env := []EnvVar{{Name: "DB_PASSWORD", Value: "fake-db-pass", Secret: true}, {Name: "LOG_LEVEL", Value: "debug"}}
		api := newApp("api", env)
		if api.UID != 200001 {
			t.Fatalf("smallest free uid: %d", api.UID)
		}

		var sealed string
		if err := db.QueryRowContext(ctx, s.Rebind("SELECT env_sealed FROM apps WHERE id = ?"), api.ID).Scan(&sealed); err != nil {
			t.Fatal(err)
		}
		if sealed == "" || strings.Contains(sealed, "fake-db-pass") {
			t.Fatalf("env stored in clear: %q", sealed)
		}
		got, err := r.Get(ctx, db, api.ID)
		if err != nil || len(got.Env) != 2 || got.Env[0] != env[0] || got.Config.StartCommand != "npm start" || got.UID != 200001 {
			t.Fatalf("Get: %+v %v", got, err)
		}
		if byName, err := r.GetByName(ctx, db, "api"); err != nil || byName.ID != api.ID {
			t.Fatalf("GetByName: %+v %v", byName, err)
		}
		for _, ref := range []string{"missing", "a\x00b", "\xff"} {
			if _, err := r.Get(ctx, db, ref); !errors.Is(err, ErrNotFound) {
				t.Fatalf("Get %q: %v", ref, err)
			}
			if _, err := r.GetByName(ctx, db, ref); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetByName %q: %v", ref, err)
			}
		}

		v1 := &Version{AppID: api.ID, Source: sites.SourceUpload, Label: "one", Status: "ready", Files: 3, SizeBytes: 10, SHA256: "aa", CreatedBy: "token:ci"}
		v2 := &Version{AppID: api.ID, Source: sites.SourcePush, Status: "building", Stage: "build", CreatedBy: "token:ci", BuildStartedAt: testNow}
		for _, v := range []*Version{v1, v2} {
			if err := r.InsertVersion(ctx, db, v); err != nil {
				t.Fatal(err)
			}
		}
		if v1.Number != 1 || v2.Number != 2 {
			t.Fatalf("numbers: %d %d", v1.Number, v2.Number)
		}
		byNum, err := r.Version(ctx, db, api.ID, "2")
		if err != nil {
			t.Fatal(err)
		}
		byID, err := r.Version(ctx, db, api.ID, v2.ID)
		if err != nil || byNum != byID || byID.Status != "building" || !byID.BuildStartedAt.Equal(testNow) {
			t.Fatalf("version lookup: %+v %+v %v", byNum, byID, err)
		}
		for _, ref := range []string{"9", "0", "3000000000", "a\x00b"} {
			if _, err := r.Version(ctx, db, api.ID, ref); !errors.Is(err, ErrVersionNotFound) {
				t.Fatalf("version %q: %v", ref, err)
			}
		}
		v2.Status, v2.Stage, v2.BuildFinishedAt = "ready", "", testNow.Add(time.Minute)
		if err := r.UpdateVersion(ctx, db, *v2); err != nil {
			t.Fatal(err)
		}
		if list, err := r.Versions(ctx, db, api.ID); err != nil || len(list) != 2 || list[0].Number != 2 || list[0].Status != "ready" {
			t.Fatalf("versions: %+v %v", list, err)
		}

		at := testNow.Add(2 * time.Minute)
		if err := r.SetActive(ctx, db, api.ID, v2.ID, v1.ID, at); err != nil {
			t.Fatal(err)
		}
		if got, _ = r.Get(ctx, db, api.ID); got.ActiveVersionID != v2.ID || got.PreviousVersionID != v1.ID || got.NextNumber != 3 {
			t.Fatalf("SetActive: %+v", got)
		}

		// Every preview gets its own uid; apps and previews share the slots (Ruling P14-U).
		feat := &Preview{AppID: api.ID, Slug: "feat", Branch: "feat", VersionID: v1.ID, Port: 20010}
		if err := r.PutPreview(ctx, db, feat); err != nil || feat.UID != 200003 {
			t.Fatalf("preview uid: %d %v", feat.UID, err)
		}
		if docs := newApp("docs", nil); docs.UID != 200004 {
			t.Fatalf("app after preview: %d", docs.UID)
		}
		feat.VersionID, feat.Port = v2.ID, 20011
		if err := r.PutPreview(ctx, db, feat); err != nil || feat.UID != 200003 {
			t.Fatalf("preview update kept uid: %d %v", feat.UID, err)
		}
		if err := r.DeletePreview(ctx, db, api.ID, "feat"); err != nil {
			t.Fatal(err)
		}
		if wiki := newApp("wiki", nil); wiki.UID != 200003 {
			t.Fatalf("freed preview uid: %d", wiki.UID)
		}

		m0 := testNow.Truncate(time.Hour)
		rows := []MetricRow{
			{AppID: api.ID, TS: m0, RSSAvg: 100, RSSMax: 150, CPURatioAvg: 0.2, ProcessesMax: 2},
			{AppID: api.ID, TS: m0.Add(time.Minute), RSSAvg: 200, RSSMax: 300, CPURatioAvg: 0.4, ProcessesMax: 3},
		}
		if err := r.InsertMetrics(ctx, db, rows); err != nil {
			t.Fatal(err)
		}
		pts, err := r.Metrics(ctx, db, api.ID, m0, m0.Add(time.Hour), time.Hour)
		if err != nil || len(pts) != 1 {
			t.Fatalf("metrics: %+v %v", pts, err)
		}
		if p := pts[0]; !p.Time.Equal(m0) || p.RSSAvg != 150 || p.RSSMax != 300 || p.ProcessesMax != 3 || p.CPURatioAvg < 0.299 || p.CPURatioAvg > 0.301 {
			t.Fatalf("aggregated point: %+v", p)
		}

		if err := r.Delete(ctx, db, api.ID); err != nil {
			t.Fatal(err)
		}
		var left int
		if err := db.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM app_versions) + (SELECT COUNT(*) FROM app_metrics)").Scan(&left); err != nil || left != 0 {
			t.Fatalf("cascade left %d rows: %v", left, err)
		}
	})
}

// testConfigAndEnv covers Normalize and ValidateEnv (no database).
func testConfigAndEnv(t *testing.T) {
	t.Helper()
	c := DefaultConfig(RuntimeNode)
	c.ConnectPorts = []int{443, 8081}
	var ve *hosts.ValidationError
	if err := c.Normalize(RuntimeNode, 8081); !errors.As(err, &ve) || ve.Field != "connect_ports" {
		t.Fatalf("admin port in connect_ports: %v", err)
	}

	for _, tc := range []struct {
		env  []EnvVar
		kind RuntimeKind
	}{
		{[]EnvVar{{Name: "PORT", Value: "1"}}, RuntimeNode},
		{[]EnvVar{{Name: "NPME_X", Value: "1"}}, RuntimeNode},
		{[]EnvVar{{Name: "1A", Value: "1"}}, RuntimeNode},
		{[]EnvVar{{Name: "GREETING", Value: `say "hi"`}}, RuntimePHP},
	} {
		if err := ValidateEnv(tc.env, tc.kind); err == nil {
			t.Errorf("%+v (%s) accepted", tc.env, tc.kind)
		}
	}
	if err := ValidateEnv([]EnvVar{{Name: "GREETING", Value: `say "hi"`}}, RuntimeNode); err != nil {
		t.Errorf("node value with a quote: %v", err)
	}
}

// TestPreviewLimits: preview_memory_mb and preview_connect_ports replace the app's limits for previews only; 0 and an
// empty list keep the app's; max_body_mb exists for Node.js only.
func TestPreviewLimits(t *testing.T) {
	c := DefaultConfig(RuntimeNode)
	c.MemoryLimitMB, c.ConnectPorts, c.PreviewConnectPorts = 512, []int{443}, []int{}
	if err := c.Normalize(RuntimeNode, 8081); err != nil {
		t.Fatal(err)
	}
	if c.MaxBodyMB != 1 || c.PreviewConnectPorts != nil {
		t.Fatalf("defaults: max_body_mb %d, preview_connect_ports %v", c.MaxBodyMB, c.PreviewConnectPorts)
	}
	a := App{UID: 200001, Config: c}
	if pa := previewApp(a, Preview{UID: 200002}); pa.UID != 200002 || pa.Config.MemoryLimitMB != 512 || !slices.Equal(pa.Config.ConnectPorts, []int{443}) {
		t.Fatalf("preview without own limits: uid %d, memory %d, ports %v", pa.UID, pa.Config.MemoryLimitMB, pa.Config.ConnectPorts)
	}
	a.Config.PreviewMemoryMB, a.Config.PreviewConnectPorts = 128, []int{80}
	if pa := previewApp(a, Preview{UID: 200002}); pa.Config.MemoryLimitMB != 128 || !slices.Equal(pa.Config.ConnectPorts, []int{80}) {
		t.Fatalf("preview with own limits: memory %d, ports %v", pa.Config.MemoryLimitMB, pa.Config.ConnectPorts)
	}
	if a.Config.MemoryLimitMB != 512 {
		t.Fatal("previewApp changed the app")
	}

	var ve *hosts.ValidationError
	for _, tc := range []struct {
		field string
		set   func(*Config)
	}{
		{"preview_memory_mb", func(c *Config) { c.PreviewMemoryMB = 16 }},
		{"preview_connect_ports", func(c *Config) { c.PreviewConnectPorts = []int{8081} }},
		{"max_body_mb", func(c *Config) { c.MaxBodyMB = 10241 }},
	} {
		c := DefaultConfig(RuntimeNode)
		tc.set(&c)
		if err := c.Normalize(RuntimeNode, 8081); !errors.As(err, &ve) || ve.Field != tc.field {
			t.Errorf("%s: %v", tc.field, err)
		}
	}
	php := DefaultConfig(RuntimePHP)
	php.MaxBodyMB = 50
	if err := php.Normalize(RuntimePHP, 8081); err != nil || php.MaxBodyMB != 0 {
		t.Fatalf("php: max_body_mb %d, %v", php.MaxBodyMB, err)
	}
}
