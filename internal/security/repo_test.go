package security

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/osv"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

var testNow = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

func TestSecurityRepo(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		r := NewRepo(s, func() time.Time { return testNow })
		db := s.DB

		// inventory
		inv := StoredInventory{Kind: "site", TargetID: "s1", VersionID: "v1", Origin: "files", CreatedAt: testNow,
			Inventory: lockfile.Inventory{
				Lockfiles: []lockfile.Info{{Path: "package-lock.json", Kind: "npm", Packages: 3}},
				Packages: []lockfile.Package{
					{Ecosystem: lockfile.NPM, Name: "a", Version: "1.0.0", Lockfiles: []int{0}},
					{Ecosystem: lockfile.NPM, Name: "b", Version: "2.0.0", Dev: true, Lockfiles: []int{0}},
					{Ecosystem: lockfile.NPM, Name: "c", Version: "3.0.0", Lockfiles: []int{0}},
				},
				Truncated: true,
			}}
		if err := r.PutInventory(ctx, db, inv); err != nil {
			t.Fatal(err)
		}
		got, ok, err := r.Inventory(ctx, db, "site", "v1")
		if err != nil || !ok || len(got.Packages) != 3 || !got.Truncated || got.Packages[1].Name != "b" || !got.Packages[1].Dev ||
			got.Lockfiles[0].Path != "package-lock.json" || !got.CreatedAt.Equal(testNow) {
			t.Fatalf("inventory: %+v %v %v", got, ok, err)
		}
		if _, ok, _ := r.Inventory(ctx, db, "app", "v1"); ok {
			t.Fatal("inventory of another kind found")
		}

		// findings
		mk := func(pkg, vuln, sev string, score float64, versions ...string) Finding {
			return Finding{Ecosystem: "npm", Package: pkg, VulnID: vuln, Versions: versions, Severity: sev, Score: score, Summary: vuln}
		}
		a, b, c := mk("a", "GHSA-a", "critical", 9.8, "1.0.0"), mk("b", "GHSA-b", "high", 7.5, "2.0.0"), mk("c", "GHSA-c", "low", 2, "3.0.0")
		added, resolved, err := r.ApplyFindings(ctx, db, "site", "s1", []Finding{a, b}, testNow)
		if err != nil || len(added) != 2 || resolved != 0 {
			t.Fatalf("apply 1: %v %d %v", added, resolved, err)
		}
		t2 := testNow.Add(time.Hour)
		b2 := mk("b", "GHSA-b", "high", 7.5, "2.0.0", "2.1.0")
		added, resolved, err = r.ApplyFindings(ctx, db, "site", "s1", []Finding{b2, c}, t2)
		if err != nil || len(added) != 1 || added[0].Package != "c" || resolved != 1 {
			t.Fatalf("apply 2: %v %d %v", added, resolved, err)
		}
		open, err := r.OpenFindings(ctx, db, "site", "s1")
		if err != nil || len(open) != 2 {
			t.Fatalf("open: %v %v", open, err)
		}
		for _, f := range open {
			if f.Package == "b" && (len(f.Versions) != 2 || !f.FirstSeenAt.Equal(testNow) || !f.LastSeenAt.Equal(t2)) {
				t.Fatalf("b: %+v", f)
			}
		}
		var aID string
		if err := db.QueryRowContext(ctx, s.Rebind(`SELECT id FROM sec_findings WHERE package = ?`), "a").Scan(&aID); err != nil {
			t.Fatal(err)
		}
		t3 := t2.Add(time.Hour)
		added, resolved, err = r.ApplyFindings(ctx, db, "site", "s1", []Finding{a, b2, c}, t3)
		if err != nil || len(added) != 1 || added[0].ID != aID || !added[0].FirstSeenAt.Equal(testNow) || resolved != 0 {
			t.Fatalf("apply 3: %v %d %v", added, resolved, err)
		}
		if _, _, err := r.ApplyFindings(ctx, db, "app", "p1", []Finding{mk("x", "GHSA-x", "medium", 5, "1.0.0")}, t3); err != nil {
			t.Fatal(err)
		}

		list, more, err := r.ListFindings(ctx, db, FindingFilter{MinSeverity: "high"})
		if err != nil || more || len(list) != 2 || list[0].Package != "a" || list[1].Package != "b" {
			t.Fatalf("list: %v %v %v", list, more, err)
		}
		list, _, _ = r.ListFindings(ctx, db, FindingFilter{Allow: func(kind, id string) bool { return kind == "app" }})
		if len(list) != 1 || list[0].Package != "x" {
			t.Fatalf("allow: %v", list)
		}
		counts, err := r.OpenCounts(ctx, db)
		if err != nil || counts["site:s1"]["critical"] != 1 || counts["site:s1"]["high"] != 1 || counts["site:s1"]["low"] != 1 || counts["app:p1"]["medium"] != 1 {
			t.Fatalf("counts: %v %v", counts, err)
		}
		if _, err := r.GetFinding(ctx, db, "nope"); !errors.Is(err, ErrFindingNotFound) {
			t.Fatalf("get: %v", err)
		}

		// delete target
		if err := r.PutTargetState(ctx, db, TargetState{Kind: "site", ID: "s1", VersionID: "v1", Status: StatusOK, Packages: 3, LastScanAt: testNow}); err != nil {
			t.Fatal(err)
		}
		if st, err := r.TargetStates(ctx, db); err != nil || len(st) != 1 || st[0].Status != StatusOK || !st[0].LastScanAt.Equal(testNow) {
			t.Fatalf("states: %v %v", st, err)
		}
		if err := r.DeleteTarget(ctx, db, "site", "s1"); err != nil {
			t.Fatal(err)
		}
		st, _ := r.TargetStates(ctx, db)
		of, _ := r.OpenFindings(ctx, db, "site", "s1")
		_, hasInv, _ := r.Inventory(ctx, db, "site", "v1")
		if len(st) != 0 || len(of) != 0 || hasInv {
			t.Fatalf("delete target: %v %v %v", st, of, hasInv)
		}

		// prune inventories: 8 inventories, only the versions w0, w3 and w7 are still stored
		if _, err := db.ExecContext(ctx, s.Rebind(`INSERT INTO sites (id, name, keep_versions, active_version_id, previous_version_id, next_number, created_at, updated_at) VALUES ('s2', 's2', 10, 'w0', '', 8, 0, 0)`)); err != nil {
			t.Fatal(err)
		}
		for _, i := range []int{0, 3, 7} {
			if _, err := db.ExecContext(ctx, s.Rebind(`INSERT INTO site_versions (id, site_id, number, source, source_ref, label, files, size_bytes, archive_sha256, created_by, created_at, activated_at)
VALUES (?, 's2', ?, 'upload', '', '', 1, 1, '', '', 0, 0)`), fmt.Sprintf("w%d", i), i); err != nil {
				t.Fatal(err)
			}
		}
		for i := range 8 {
			in := StoredInventory{Kind: "site", TargetID: "s2", VersionID: fmt.Sprintf("w%d", i), Origin: "files", CreatedAt: testNow.Add(time.Duration(i) * time.Minute)}
			if err := r.PutInventory(ctx, db, in); err != nil {
				t.Fatal(err)
			}
		}
		n, err := r.PruneInventories(ctx, db)
		if err != nil || n != 5 {
			t.Fatalf("prune inventories: %d %v", n, err)
		}
		for _, v := range []string{"w0", "w3", "w7"} {
			if _, ok, _ := r.Inventory(ctx, db, "site", v); !ok {
				t.Fatalf("%s pruned", v)
			}
		}
		if _, ok, _ := r.Inventory(ctx, db, "site", "w1"); ok {
			t.Fatal("w1 kept")
		}

		// prune findings and vulns
		if _, _, err := r.ApplyFindings(ctx, db, "site", "s3", []Finding{a}, testNow); err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.ApplyFindings(ctx, db, "site", "s3", nil, testNow); err != nil {
			t.Fatal(err)
		}
		if err := r.PutVuln(ctx, db, osv.Vuln{ID: "GHSA-old", Summary: "x"}, "2026-01-01T00:00:00Z", testNow); err != nil {
			t.Fatal(err)
		}
		cv, err := r.CachedVulns(ctx, db, []string{"GHSA-old", "GHSA-none"})
		if err != nil || len(cv) != 1 || cv["GHSA-old"].Modified != "2026-01-01T00:00:00Z" || cv["GHSA-old"].Vuln.Summary != "x" {
			t.Fatalf("vulns: %v %v", cv, err)
		}
		if err := r.Prune(ctx, testNow.Add(91*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		var cnt int
		if err := db.QueryRowContext(ctx, s.Rebind(`SELECT COUNT(*) FROM sec_findings WHERE target_id = ?`), "s3").Scan(&cnt); err != nil || cnt != 0 {
			t.Fatalf("resolved finding kept: %d %v", cnt, err)
		}
		if cv, _ := r.CachedVulns(ctx, db, []string{"GHSA-old"}); len(cv) != 0 {
			t.Fatal("old vuln kept")
		}

		// settings
		st0, err := r.LoadSettings(ctx)
		if err != nil || !st0.Enabled || st0.EventMinSeverity != "high" || st0.EventDev || st0.ExcludePackages == nil {
			t.Fatalf("defaults: %+v %v", st0, err)
		}
		var ve *hosts.ValidationError
		if err := (Settings{EventMinSeverity: "urgent"}).Validate(); !errors.As(err, &ve) || ve.Field != "event_min_severity" {
			t.Fatalf("severity: %v", err)
		}
		if err := (Settings{EventMinSeverity: "high", ExcludePackages: []string{"["}}).Validate(); !errors.As(err, &ve) || ve.Field != "exclude_packages" {
			t.Fatalf("pattern: %v", err)
		}
	})
}
