package sites

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

var testNow = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func TestSitesRepo(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		r := NewRepo(s, func() time.Time { return testNow })
		db := s.DB

		site := &Site{Name: "shop", KeepVersions: 10}
		if err := r.Insert(ctx, db, site); err != nil {
			t.Fatal(err)
		}
		got, err := r.GetByName(ctx, db, "shop")
		if err != nil || got.ID != site.ID || got.NextNumber != 1 || got.KeepVersions != 10 || !got.CreatedAt.Equal(testNow) {
			t.Fatalf("GetByName: %+v %v", got, err)
		}
		if err := r.Insert(ctx, db, &Site{Name: "shop", KeepVersions: 10}); !errors.Is(err, ErrNameTaken) {
			t.Fatalf("duplicate name: %v", err)
		}
		if _, err := r.Get(ctx, db, "missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing site: %v", err)
		}

		v1 := &Version{SiteID: site.ID, Source: SourceUpload, Label: "one", Files: 3, SizeBytes: 10, SHA256: "aa", CreatedBy: "token:ci"}
		v2 := &Version{SiteID: site.ID, Source: SourceRelease, SourceRef: "v2", Files: 4, SizeBytes: 20, SHA256: "bb", CreatedBy: "token:ci"}
		for _, v := range []*Version{v1, v2} {
			if err := r.InsertVersion(ctx, db, v); err != nil {
				t.Fatal(err)
			}
		}
		if v1.Number != 1 || v2.Number != 2 {
			t.Fatalf("numbers: %d %d", v1.Number, v2.Number)
		}
		if got, _ = r.Get(ctx, db, site.ID); got.NextNumber != 3 {
			t.Fatalf("next_number: %d", got.NextNumber)
		}
		byNum, err := r.Version(ctx, db, site.ID, "2")
		if err != nil {
			t.Fatal(err)
		}
		byID, err := r.Version(ctx, db, site.ID, v2.ID)
		if err != nil || byNum != byID || byID.SourceRef != "v2" || byID.Source != SourceRelease {
			t.Fatalf("version lookup: %+v %+v %v", byNum, byID, err)
		}
		for _, ref := range []string{"9", "0", "-1", "3000000000", "a\x00b", "\xff"} {
			if _, err := r.Version(ctx, db, site.ID, ref); !errors.Is(err, ErrVersionNotFound) {
				t.Fatalf("version %q: %v", ref, err)
			}
		}
		list, err := r.Versions(ctx, db, site.ID)
		if err != nil || len(list) != 2 || list[0].Number != 2 {
			t.Fatalf("versions: %+v %v", list, err)
		}

		at := testNow.Add(time.Minute)
		if err := r.SetActive(ctx, db, site.ID, v2.ID, v1.ID, at); err != nil {
			t.Fatal(err)
		}
		got, _ = r.Get(ctx, db, site.ID)
		act, _ := r.Version(ctx, db, site.ID, v2.ID)
		if got.ActiveVersionID != v2.ID || got.PreviousVersionID != v1.ID || !act.ActivatedAt.Equal(at) {
			t.Fatalf("SetActive: %+v %+v", got, act)
		}

		rs := ReleaseSource{SiteID: site.ID, Enabled: true, Repo: "octo-org/octo-site", AssetName: "site.zip", IntervalMinutes: 60, NextCheckAt: testNow}
		if err := r.PutReleaseSource(ctx, db, rs); err != nil {
			t.Fatal(err)
		}
		rs.Repo = "octo-org/other"
		if err := r.PutReleaseSource(ctx, db, rs); err != nil {
			t.Fatal(err)
		}
		if back, ok, err := r.ReleaseSource(ctx, db, site.ID); err != nil || !ok || back != rs {
			t.Fatalf("release source: %+v %v %v", back, ok, err)
		}
		if due, err := r.DueReleaseSources(ctx, db, testNow); err != nil || len(due) != 1 {
			t.Fatalf("due: %+v %v", due, err)
		}
		if due, _ := r.DueReleaseSources(ctx, db, testNow.Add(-time.Second)); len(due) != 0 {
			t.Fatalf("not yet due: %+v", due)
		}

		if err := r.DeleteVersion(ctx, db, v1.ID); err != nil {
			t.Fatal(err)
		}
		if all, err := r.AllVersions(ctx, db); err != nil || len(all) != 1 {
			t.Fatalf("all versions: %+v %v", all, err)
		}

		if err := r.Delete(ctx, db, site.ID); err != nil {
			t.Fatal(err)
		}
		if all, _ := r.AllVersions(ctx, db); len(all) != 0 {
			t.Fatalf("versions survived delete: %+v", all)
		}
		if _, ok, _ := r.ReleaseSource(ctx, db, site.ID); ok {
			t.Fatal("release source survived delete")
		}
		if err := r.Delete(ctx, db, site.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("second delete: %v", err)
		}
	})
}

func TestValidateName(t *testing.T) {
	for _, n := range []string{"shop", "a", "my-site-2"} {
		if err := ValidateName(n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range []string{"Shop", "-a", "a-", "a_b", "", strings.Repeat("a", 64), "01941e2a-0000-7000-8000-000000000000"} {
		if err := ValidateName(n); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
}
