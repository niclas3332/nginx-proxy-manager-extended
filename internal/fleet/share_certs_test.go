package fleet_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/notify"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

type okApplier struct{}

func (okApplier) Prepare(context.Context, hosts.State) (proxy.Pending, error) {
	return okPending{}, nil
}
func (okApplier) RedactedDiff(hosts.State, hosts.State) (string, error) { return "", nil }

type okPending struct{}

func (okPending) Diff() string    { return "" }
func (okPending) Activate() error { return nil }
func (okPending) Discard()        {}

// side is one npme (controller or instance) with notify, certs and proxy services and its share applier.
type side struct {
	notify  *notify.Service
	certs   *certs.Service
	proxy   *proxy.Service
	applier *fleet.ShareApplier
	repo    *fleetstore.Repo
	store   *store.Store
}

func newSide(t *testing.T) side {
	t.Helper()
	s := open(t)
	if err := fleetstore.Migrate(context.Background(), s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	al := audit.NewLogger(s, time.Now)
	px := proxy.NewService(s, hosts.NewRepo(s, time.Now), okApplier{}, al, nil)
	cs := certs.NewService(s, certs.NewRepo(s, box, time.Now), nil, t.TempDir(), px, al, time.Now)
	n := notify.New(notify.Options{Store: s, Box: box, Audit: al, Hosts: px, Log: quiet()})
	repo := fleetstore.NewRepo(s, nil)
	a := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: repo, Notify: n, Certs: cs, Proxy: px, HostIDs: fleet.HostIDsFunc(px), Log: quiet()})
	n.SetManagedCheck(a.IsManaged)
	cs.SetManagedCheck(a.IsManaged)
	px.SetManagedCheck(a.IsManaged)
	return side{notify: n, certs: cs, proxy: px, applier: a, repo: repo, store: s}
}

// syncShares sends the whole snapshot for instanceID to a and deletes the copies the snapshot no longer has (like a
// reconcile, without the hash diff).
func syncShares(t *testing.T, src fleet.ShareSource, instanceID string, a *fleet.ShareApplier) []string {
	t.Helper()
	ctx := context.Background()
	set, err := src.Snapshot(ctx, instanceID)
	if err != nil {
		t.Fatal(err)
	}
	want := map[fleet.CopyRef]bool{}
	for _, d := range set.DNS {
		want[fleet.CopyRef{Kind: fleet.KindDNSCredential, OriginID: d.OriginID}] = true
	}
	for _, c := range set.Certs {
		want[fleet.CopyRef{Kind: fleet.KindCertificate, OriginID: c.OriginID}] = true
	}
	for _, x := range set.ACLs {
		want[fleet.CopyRef{Kind: fleet.KindAccessList, OriginID: x.OriginID}] = true
	}
	for _, c := range set.Channels {
		want[fleet.CopyRef{Kind: fleet.KindChannel, OriginID: c.OriginID}] = true
	}
	state, _, err := a.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var del []fleet.CopyRef
	for _, c := range state {
		if ref := (fleet.CopyRef{Kind: c.Kind, OriginID: c.OriginID}); !want[ref] {
			del = append(del, ref)
		}
	}
	if err := a.Apply(ctx, set, del); err != nil {
		t.Fatal(err)
	}
	_, skipped, err := a.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return skipped
}

func certPair(t *testing.T, name string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nb := time.Now().Add(-time.Hour)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: nb, NotAfter: nb.Add(90 * 24 * time.Hour), DNSNames: []string{name}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

func shareAll(t *testing.T, r *fleetstore.Repo, kind, id, mode string) {
	t.Helper()
	if err := r.PutShare(context.Background(), fleetstore.Share{Kind: kind, ObjectID: id, Mode: mode}); err != nil {
		t.Fatal(err)
	}
}

func TestShareCertsDNSAccessLists(t *testing.T) {
	ctx := context.Background()
	ctrl, inst := newSide(t), newSide(t)

	cp, kp := certPair(t, "a.example.test")
	cert, err := ctrl.certs.CreateCertificate(ctx, userActor, certs.Certificate{Name: "web", Source: certs.SourceCustom, CertPEM: cp, KeyPEM: kp}, false)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := ctrl.certs.CreateDNSCredential(ctx, userActor, certs.DNSCredential{Name: "cf", Provider: "cloudflare",
		Values: map[string]string{"CF_DNS_API_TOKEN": "tok-1"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ctrl.proxy.CreateAccessList(ctx, userActor, hosts.AccessList{Name: "team", Satisfy: "all",
		Users: []hosts.BasicUser{{Username: "bob", Password: "secret-1"}}, Rules: []hosts.IPRule{{Action: "allow", CIDR: "192.0.2.0/24"}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	src := fleet.NewShareSource(fleet.ShareSourceOptions{Notify: ctrl.notify, Certs: ctrl.certs, Proxy: ctrl.proxy, Repo: ctrl.repo,
		HostKeys: fleet.HostKeysFunc(ctrl.proxy), Identity: testKey(t), Log: quiet()})

	// default: certificates, DNS credentials and access lists are not shared
	if set, err := src.Snapshot(ctx, "i1"); err != nil || len(set.Certs)+len(set.DNS)+len(set.ACLs) != 0 {
		t.Fatalf("default snapshot: %+v %v", set, err)
	}
	shareAll(t, ctrl.repo, fleet.KindCertificate, cert.ID, fleet.ShareAll)
	shareAll(t, ctrl.repo, fleet.KindDNSCredential, cred.ID, fleet.ShareAll)
	shareAll(t, ctrl.repo, fleet.KindAccessList, list.Item.ID, fleet.ShareAll)
	if skipped := syncShares(t, src, "i1", inst.applier); len(skipped) != 0 {
		t.Fatalf("skipped %q", skipped)
	}

	// the certificate arrives as an uploaded certificate with the same PEM and key
	ic, _ := inst.certs.ListCertificates(ctx)
	if len(ic) != 1 || ic[0].Source != certs.SourceCustom || ic[0].Name != "web" || ic[0].CertPEM != cp {
		t.Fatalf("certificate copy %+v", ic)
	}
	copyID := ic[0].ID
	if key, err := inst.certs.CertificateKeyPEM(ctx, copyID); err != nil || key != kp {
		t.Fatalf("copied key: %v", err)
	}
	ids, _ := inst.certs.ListDNSCredentials(ctx)
	if len(ids) != 1 {
		t.Fatalf("credential copies %+v", ids)
	}
	if v, err := inst.certs.DNSCredentialValues(ctx, ids[0].ID); err != nil || v["CF_DNS_API_TOKEN"] != "tok-1" {
		t.Fatalf("copied values: %v", err)
	}
	ia, _ := inst.proxy.ListAccessLists(ctx)
	if len(ia) != 1 || ia[0].Name != "team" || len(ia[0].Rules) != 1 {
		t.Fatalf("access list copies %+v", ia)
	}
	aclID := ia[0].ID
	ih, _ := inst.proxy.AccessListHashes(ctx, aclID)
	ch, _ := ctrl.proxy.AccessListHashes(ctx, list.Item.ID)
	if ih["bob"] == "" || ih["bob"] != ch["bob"] || bcrypt.CompareHashAndPassword([]byte(ih["bob"]), []byte("secret-1")) != nil {
		t.Fatal("the access list copy does not keep the password hash")
	}
	// copies are read-only for everyone but the fleet apply
	if _, err := inst.certs.UpdateCertificate(ctx, userActor, copyID, certs.Certificate{Name: "x", Source: certs.SourceCustom}, false); !errors.Is(err, fleetapply.ErrManaged) {
		t.Fatalf("user update of a copy: %v", err)
	}

	// a new PEM on the controller (a renewal) updates the copy in place
	cp2, kp2 := certPair(t, "a.example.test")
	if _, err := ctrl.certs.UpdateCertificate(ctx, userActor, cert.ID, certs.Certificate{Name: "web", Source: certs.SourceCustom, CertPEM: cp2, KeyPEM: kp2}, false); err != nil {
		t.Fatal(err)
	}
	syncShares(t, src, "i1", inst.applier)
	if got, err := inst.certs.GetCertificate(ctx, copyID); err != nil || got.CertPEM != cp2 {
		t.Fatalf("renewed copy: %v", err)
	}
	if key, _ := inst.certs.CertificateKeyPEM(ctx, copyID); key != kp2 {
		t.Fatal("renewed copy keeps the old key")
	}

	// a local object of the same name is never overwritten: the copy is skipped
	if _, err := inst.certs.CreateDNSCredential(ctx, userActor, certs.DNSCredential{Name: "local", Provider: "cloudflare",
		Values: map[string]string{"CF_DNS_API_TOKEN": "mine"}}, false); err != nil {
		t.Fatal(err)
	}
	other, err := ctrl.certs.CreateDNSCredential(ctx, userActor, certs.DNSCredential{Name: "local", Provider: "cloudflare",
		Values: map[string]string{"CF_DNS_API_TOKEN": "theirs"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	shareAll(t, ctrl.repo, fleet.KindDNSCredential, other.ID, fleet.ShareAll)
	skipped := syncShares(t, src, "i1", inst.applier)
	if !slices.Contains(skipped, `DNS credential "local": the name is used by a local object`) {
		t.Fatalf("skipped %q", skipped)
	}

	// a host uses the certificate and access list copies: State reports it
	h := hosts.Host{Name: "shop", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"a.example.test"},
		Proxy: &hosts.ProxyConfig{Scheme: "http", Host: "app", Port: 8080}, Network: hosts.NetworkPolicy{Mode: "everyone"},
		CertificateID: copyID, AccessListID: aclID}
	if _, err := inst.proxy.CreateHost(ctx, userActor, h, false); err != nil {
		t.Fatal(err)
	}
	state, _, _ := inst.applier.State(ctx)
	for _, c := range state {
		if (c.Kind == fleet.KindCertificate || c.Kind == fleet.KindAccessList) && !slices.Equal(c.UsedBy, []string{"a.example.test"}) {
			t.Fatalf("%s used by %q", c.Kind, c.UsedBy)
		}
	}

	// share none: unused copies are deleted, copies a host uses stay as local objects
	shareAll(t, ctrl.repo, fleet.KindCertificate, cert.ID, fleet.ShareNone)
	shareAll(t, ctrl.repo, fleet.KindDNSCredential, cred.ID, fleet.ShareNone)
	shareAll(t, ctrl.repo, fleet.KindAccessList, list.Item.ID, fleet.ShareNone)
	syncShares(t, src, "i1", inst.applier)
	if _, err := inst.certs.GetCertificate(ctx, copyID); err != nil || inst.certs.FleetManaged(ctx, fleet.KindCertificate, copyID) {
		t.Fatalf("certificate in use: %v, managed %v", err, inst.certs.FleetManaged(ctx, fleet.KindCertificate, copyID))
	}
	if _, err := inst.proxy.GetAccessList(ctx, aclID); err != nil || inst.proxy.FleetManaged(ctx, fleet.KindAccessList, aclID) {
		t.Fatalf("access list in use: %v", err)
	}
	ids, _ = inst.certs.ListDNSCredentials(ctx)
	if len(ids) != 1 || ids[0].Name != "local" {
		t.Fatalf("credentials after share none: %+v", ids)
	}
	for _, kind := range []string{fleet.KindCertificate, fleet.KindDNSCredential, fleet.KindAccessList} {
		if rows, _ := inst.repo.ListCopies(ctx, kind); len(rows) != 0 {
			t.Fatalf("%s copy rows left: %+v", kind, rows)
		}
	}
}

// TestShareCertRenewalNotBlockedByLocalName: certificate names are not unique. A local certificate created after the
// copy with the same name never blocks a renewal of the copy; a new copy of a taken name is skipped.
func TestShareCertRenewalNotBlockedByLocalName(t *testing.T) {
	ctx := context.Background()
	ctrl, inst := newSide(t), newSide(t)
	cp, kp := certPair(t, "a.example.test")
	cert, err := ctrl.certs.CreateCertificate(ctx, userActor, certs.Certificate{Name: "web", Source: certs.SourceCustom, CertPEM: cp, KeyPEM: kp}, false)
	if err != nil {
		t.Fatal(err)
	}
	shareAll(t, ctrl.repo, fleet.KindCertificate, cert.ID, fleet.ShareAll)
	src := fleet.NewShareSource(fleet.ShareSourceOptions{Notify: ctrl.notify, Certs: ctrl.certs, Proxy: ctrl.proxy, Repo: ctrl.repo,
		HostKeys: fleet.HostKeysFunc(ctrl.proxy), Identity: testKey(t), Log: quiet()})
	syncShares(t, src, "i1", inst.applier)
	ic, _ := inst.certs.ListCertificates(ctx)
	if len(ic) != 1 {
		t.Fatalf("copies %+v", ic)
	}
	copyID := ic[0].ID

	lp, lk := certPair(t, "b.example.test")
	if _, err := inst.certs.CreateCertificate(ctx, userActor, certs.Certificate{Name: "web", Source: certs.SourceCustom, CertPEM: lp, KeyPEM: lk}, false); err != nil {
		t.Fatal(err)
	}
	cp2, kp2 := certPair(t, "a.example.test")
	if _, err := ctrl.certs.UpdateCertificate(ctx, userActor, cert.ID, certs.Certificate{Name: "web", Source: certs.SourceCustom, CertPEM: cp2, KeyPEM: kp2}, false); err != nil {
		t.Fatal(err)
	}
	if skipped := syncShares(t, src, "i1", inst.applier); len(skipped) != 0 {
		t.Fatalf("skipped %q", skipped)
	}
	if got, err := inst.certs.GetCertificate(ctx, copyID); err != nil || got.CertPEM != cp2 {
		t.Fatalf("renewal did not reach the copy: %v", err)
	}

	// a rename on the controller to a name taken locally: the copy keeps its name, a renewal still arrives
	if _, err := inst.certs.CreateCertificate(ctx, userActor, certs.Certificate{Name: "shop", Source: certs.SourceCustom, CertPEM: lp, KeyPEM: lk}, false); err != nil {
		t.Fatal(err)
	}
	cp3, kp3 := certPair(t, "a.example.test")
	if _, err := ctrl.certs.UpdateCertificate(ctx, userActor, cert.ID, certs.Certificate{Name: "shop", Source: certs.SourceCustom, CertPEM: cp3, KeyPEM: kp3}, false); err != nil {
		t.Fatal(err)
	}
	skipped := syncShares(t, src, "i1", inst.applier)
	if got, _ := inst.certs.GetCertificate(ctx, copyID); got.CertPEM != cp3 || got.Name != "web" {
		t.Fatalf("copy after a rename to a taken name: %q", got.Name)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], `keeps the name "web"`) {
		t.Fatalf("skipped %q", skipped)
	}

	// a new copy whose name a local certificate has is skipped
	np, nk := certPair(t, "c.example.test")
	other, err := ctrl.certs.CreateCertificate(ctx, userActor, certs.Certificate{Name: "web", Source: certs.SourceCustom, CertPEM: np, KeyPEM: nk}, false)
	if err != nil {
		t.Fatal(err)
	}
	shareAll(t, ctrl.repo, fleet.KindCertificate, other.ID, fleet.ShareAll)
	skipped = syncShares(t, src, "i1", inst.applier)
	if !slices.Contains(skipped, `Certificate "web": the name is used by a local object`) {
		t.Fatalf("skipped %q", skipped)
	}
	if ic, _ := inst.certs.ListCertificates(ctx); len(ic) != 3 {
		t.Fatalf("certificates %d, want 3", len(ic))
	}
}

// TestShareRenameToLocalNameStillUpdatesContent: a controller rename to a name a local object uses must not stop
// content updates of DNS credential and access list copies; the copy keeps its name.
func TestShareRenameToLocalNameStillUpdatesContent(t *testing.T) {
	ctx := context.Background()
	ctrl, inst := newSide(t), newSide(t)
	cred, err := ctrl.certs.CreateDNSCredential(ctx, userActor, certs.DNSCredential{Name: "cf", Provider: "cloudflare",
		Values: map[string]string{"CF_DNS_API_TOKEN": "tok-1"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ctrl.proxy.CreateAccessList(ctx, userActor, hosts.AccessList{Name: "team", Satisfy: "all",
		Users: []hosts.BasicUser{{Username: "bob", Password: "secret-1"}, {Username: "eve", Password: "secret-2"}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	shareAll(t, ctrl.repo, fleet.KindDNSCredential, cred.ID, fleet.ShareAll)
	shareAll(t, ctrl.repo, fleet.KindAccessList, list.Item.ID, fleet.ShareAll)
	src := fleet.NewShareSource(fleet.ShareSourceOptions{Notify: ctrl.notify, Certs: ctrl.certs, Proxy: ctrl.proxy, Repo: ctrl.repo,
		HostKeys: fleet.HostKeysFunc(ctrl.proxy), Identity: testKey(t), Log: quiet()})
	syncShares(t, src, "i1", inst.applier)

	if _, err := inst.certs.CreateDNSCredential(ctx, userActor, certs.DNSCredential{Name: "dns2", Provider: "cloudflare",
		Values: map[string]string{"CF_DNS_API_TOKEN": "mine"}}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := inst.proxy.CreateAccessList(ctx, userActor, hosts.AccessList{Name: "staff", Satisfy: "all"}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.certs.UpdateDNSCredential(ctx, userActor, cred.ID, certs.DNSCredential{Name: "dns2", Provider: "cloudflare",
		Values: map[string]string{"CF_DNS_API_TOKEN": "tok-2"}}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.proxy.UpdateAccessList(ctx, userActor, list.Item.ID, hosts.AccessList{Name: "staff", Satisfy: "all",
		Users: []hosts.BasicUser{{Username: "bob", Password: "secret-1"}}}, false); err != nil {
		t.Fatal(err)
	}
	skipped := syncShares(t, src, "i1", inst.applier)
	if len(skipped) != 2 {
		t.Fatalf("skipped %q", skipped)
	}
	for _, want := range []string{`DNS credential "dns2": keeps the name "cf"`, `Access list "staff": keeps the name "team"`} {
		if !slices.ContainsFunc(skipped, func(s string) bool { return strings.Contains(s, want) }) {
			t.Fatalf("missing %q in %q", want, skipped)
		}
	}
	for _, c := range func() []certs.DNSCredential { l, _ := inst.certs.ListDNSCredentials(ctx); return l }() {
		if c.Name == "cf" {
			if v, _ := inst.certs.DNSCredentialValues(ctx, c.ID); v["CF_DNS_API_TOKEN"] != "tok-2" {
				t.Fatalf("DNS values %v", v)
			}
		}
	}
	for _, a := range func() []hosts.AccessList { l, _ := inst.proxy.ListAccessLists(ctx); return l }() {
		if a.Name == "team" && len(a.Users) != 1 {
			t.Fatalf("access list users %+v", a.Users)
		}
	}
}
