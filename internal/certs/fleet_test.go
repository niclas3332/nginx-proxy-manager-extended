package certs

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestFleetManagedCopies(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, ts := context.Background(), newTestService(t, s)
		certPEM, key, _, _ := selfSigned(t, "copy.example.com")
		der, _ := x509.MarshalPKCS8PrivateKey(key)
		keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		c, err := ts.svc.CreateCertificate(ctx, testActor, Certificate{Name: "copy", Source: SourceCustom, CertPEM: certPEM, KeyPEM: keyPEM}, false)
		if err != nil {
			t.Fatal(err)
		}
		d, err := ts.svc.CreateDNSCredential(ctx, testActor, DNSCredential{Name: "cf", Provider: "cloudflare",
			Values: map[string]string{"CF_DNS_API_TOKEN": "tok-1"}}, false)
		if err != nil {
			t.Fatal(err)
		}
		managed := map[string]bool{fleetapply.KindCertificate + c.ID: true, fleetapply.KindDNSCredential + d.ID: true}
		ts.svc.SetManagedCheck(func(_ context.Context, kind, id string) bool { return managed[kind+id] })

		rename := Certificate{Name: "renamed", Source: SourceCustom}
		cred := DNSCredential{Name: "cf2", Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "tok-2"}}
		for name, err := range map[string]error{
			"update certificate":  second(ts.svc.UpdateCertificate(ctx, testActor, c.ID, rename, false)),
			"delete certificate":  second(ts.svc.DeleteCertificate(ctx, testActor, c.ID, true)),
			"renew certificate":   second(ts.svc.RenewCertificate(ctx, testActor, c.ID, false)),
			"update credential":   second(ts.svc.UpdateDNSCredential(ctx, testActor, d.ID, cred, false)),
			"delete credential":   second(ts.svc.DeleteDNSCredential(ctx, testActor, d.ID, false)),
			"import update cred.": ts.svc.Import(ctx, testActor, ImportSet{UpdateCredentials: []DNSCredential{{ID: d.ID, Name: "cf", Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "x"}}}}, false, nil),
		} {
			if !errors.Is(err, fleetapply.ErrManaged) {
				t.Errorf("%s: %v, want ErrManaged", name, err)
			}
		}

		// the fleet apply may change a copy
		if got, err := ts.svc.UpdateCertificate(fleetapply.WithApply(ctx), testActor, c.ID, rename, false); err != nil || got.Name != "renamed" {
			t.Fatalf("apply update: %+v %v", got, err)
		}

		// the commit function runs inside the write tx, after the write; its error rolls the write back
		var seen []string
		commit := func(fail bool) context.Context {
			return fleetapply.WithCommit(ctx, func(ctx context.Context, tx *sql.Tx, id string) error {
				var name string
				if err := tx.QueryRowContext(ctx, s.Rebind("SELECT name FROM dns_credentials WHERE id = ?"), id).Scan(&name); err != nil {
					return err
				}
				seen = append(seen, id+"="+name)
				if fail {
					return errors.New("copy row failed")
				}
				return nil
			})
		}
		if _, err := ts.svc.UpdateDNSCredential(commit(true), testActor, d.ID, cred, false); err == nil || err.Error() != "copy row failed" {
			t.Fatalf("failing commit: %v", err)
		}
		if got, _ := ts.svc.GetDNSCredential(ctx, d.ID); got.Name != "cf" {
			t.Fatalf("failed commit kept the write: %q", got.Name)
		}
		if _, err := ts.svc.UpdateDNSCredential(commit(false), testActor, d.ID, cred, false); err != nil {
			t.Fatal(err)
		}
		if got, _ := ts.svc.GetDNSCredential(ctx, d.ID); got.Name != "cf2" {
			t.Fatalf("name = %q, want cf2", got.Name)
		}
		if len(seen) != 2 || seen[0] != d.ID+"=cf2" || seen[1] != d.ID+"=cf2" {
			t.Fatalf("commit saw %v", seen)
		}

		// the delete guard runs before a delete of a local object, also on dry runs
		guardErr := errors.New("used on an instance")
		var guarded []string
		ts.svc.SetDeleteGuard(func(_ context.Context, kind, id string) error {
			guarded = append(guarded, kind+":"+id)
			return guardErr
		})
		managed = nil
		if _, err := ts.svc.DeleteDNSCredential(ctx, testActor, d.ID, true); !errors.Is(err, guardErr) {
			t.Fatalf("guarded delete: %v", err)
		}
		if _, err := ts.svc.DeleteCertificate(ctx, testActor, c.ID, false); !errors.Is(err, guardErr) {
			t.Fatalf("guarded certificate delete: %v", err)
		}
		if len(guarded) != 2 || guarded[0] != fleetapply.KindDNSCredential+":"+d.ID || guarded[1] != fleetapply.KindCertificate+":"+c.ID {
			t.Fatalf("guard calls %v", guarded)
		}
		if _, err := ts.svc.GetCertificate(ctx, c.ID); err != nil {
			t.Fatalf("guarded certificate is gone: %v", err)
		}
	})
}

func second[T any](_ T, err error) error { return err }
