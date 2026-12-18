package sites

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// A deploy that would make all stored versions larger than sites_quota_mb is refused with a QuotaError (507
// storage_full); what the deploy's prune frees counts.
func TestSitesQuota(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := New(Options{Store: st, Hosts: &stubHosts{st: st}, Dir: t.TempDir(), Now: func() time.Time { return testNow },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	actor := Actor{Principal: authz.Principal{Kind: authz.PrincipalSession}, IP: "192.0.2.1"}
	if _, err := svc.Create(ctx, actor, SiteInput{Name: "big", KeepVersions: 1}, false); err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("x", 400<<10) // 400 KiB per version
	deploy := func(label string, dryRun bool) error {
		_, err := svc.Deploy(ctx, actor, "big", bytes.NewReader(zipOf(t, zent{name: "index.html", body: label + body})),
			DeployOptions{Source: SourceUpload, Label: label, Activate: true, DryRun: dryRun})
		return err
	}
	if _, err := svc.UpdateSettings(ctx, actor, Settings{QuotaMB: -1}, false); err == nil {
		t.Fatal("negative quota accepted")
	}
	if _, err := svc.UpdateSettings(ctx, actor, Settings{QuotaMB: 1}, false); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"a", "b"} { // the second fits: 2 × 400 KiB ≤ 1 MiB
		if err := deploy(l, false); err != nil {
			t.Fatalf("deploy %s: %v", l, err)
		}
	}
	// keep_versions 1: the third version drops the oldest (neither active nor previous then), so it fits
	if err := deploy("c", false); err != nil {
		t.Fatalf("deploy c with prune: %v", err)
	}
	// keep_versions 10: nothing is pruned, so a third 400 KiB version does not fit
	if _, err := svc.Update(ctx, actor, "big", SiteInput{KeepVersions: 10}, false); err != nil {
		t.Fatal(err)
	}
	var qe *QuotaError
	if err := deploy("d", true); !errors.As(err, &qe) || !errors.Is(err, ErrStorageFull) {
		t.Fatalf("dry run over the quota = %v", err)
	}
	if err := deploy("d", false); !errors.As(err, &qe) {
		t.Fatalf("deploy over the quota = %v", err)
	}
	if vs, _ := svc.Versions(ctx, "big"); len(vs) != 2 || svc.StorageBytes() != vs[0].SizeBytes+vs[1].SizeBytes {
		t.Fatalf("refused deploy left %d versions, storage %d", len(vs), svc.StorageBytes())
	}
	if _, err := svc.UpdateSettings(ctx, actor, Settings{}, false); err != nil { // 0 = no limit
		t.Fatal(err)
	}
	if err := deploy("d", false); err != nil {
		t.Fatal(err)
	}
}
