package dnsmgmt

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

type fakeCreds struct{ list []certs.DNSCredential }

func (f fakeCreds) ListDNSCredentials(context.Context) ([]certs.DNSCredential, error) {
	return f.list, nil
}
func (f fakeCreds) GetDNSCredential(_ context.Context, id string) (certs.DNSCredential, error) {
	for _, c := range f.list {
		if c.ID == id {
			return c, nil
		}
	}
	return certs.DNSCredential{}, hosts.ErrNotFound
}
func (f fakeCreds) DNSCredentialValues(context.Context, string) (map[string]string, error) {
	return map[string]string{"CF_DNS_API_TOKEN": "tok"}, nil
}

// fakeDNS is one zone example.com in memory.
type fakeDNS struct {
	recs   map[string]Record
	next   int
	writes int
}

func (f *fakeDNS) ListZones(context.Context) ([]Zone, error) {
	return []Zone{{ID: "z1", Name: "example.com", Status: "active"}}, nil
}
func (f *fakeDNS) ListRecords(_ context.Context, zone string) ([]Record, error) {
	var out []Record
	for _, r := range f.recs {
		out = append(out, r)
	}
	return out, nil
}
func (f *fakeDNS) CreateRecord(_ context.Context, _ string, r Record) (Record, error) {
	f.next++
	f.writes++
	r.ID = fmt.Sprintf("n%d", f.next)
	f.recs[r.ID] = r
	return r, nil
}
func (f *fakeDNS) UpdateRecord(_ context.Context, _ string, r Record, setComment bool) (Record, error) {
	f.writes++
	cur, ok := f.recs[r.ID]
	if !ok {
		return Record{}, errors.New("missing")
	}
	if !setComment {
		r.Comment = cur.Comment
	}
	f.recs[r.ID] = r
	return r, nil
}
func (f *fakeDNS) DeleteRecord(_ context.Context, _, id string) error {
	f.writes++
	delete(f.recs, id)
	return nil
}
func (f *fakeDNS) SetProxied(_ context.Context, _, id string, p bool) (Record, error) {
	f.writes++
	r := f.recs[id]
	r.Proxied = p
	f.recs[id] = r
	return r, nil
}

func newTest(t *testing.T, s *store.Store) (*Service, *fakeDNS) {
	dns := &fakeDNS{recs: map[string]Record{
		"tun":  {ID: "tun", Type: "CNAME", Name: "tunnel.example.com", Content: "abc.cfargotunnel.com", Proxied: true},
		"mine": {ID: "mine", Type: "A", Name: "www.example.com", Content: "192.0.2.1", Comment: HostComment("local", "h1")},
		"user": {ID: "user", Type: "A", Name: "shop.example.com", Content: "198.51.100.7", Comment: "by hand"},
		"oth":  {ID: "oth", Type: "A", Name: "other.example.com", Content: "192.0.2.9", Comment: HostComment("local", "h2")},
	}}
	svc := New(Options{Store: s, Creds: fakeCreds{list: []certs.DNSCredential{{ID: "c1", Name: "CF", Provider: "cloudflare", UpdatedAt: time.UnixMilli(1)}}},
		NewProvider: func(string, map[string]string) (Provider, error) { return dns, nil }})
	if err := svc.SetLinked(context.Background(), Actor{}, "c1", true, false); err != nil {
		t.Fatal(err)
	}
	return svc, dns
}

func TestProtection(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, dns := newTest(t, s)
		var pe *ProtectedError
		// a tunnel record is never changed, also with confirm
		if _, err := svc.DeleteRecord(ctx, Actor{}, "z1", "tun", true, false); !errors.As(err, &pe) || pe.Reason != "tunnel" {
			t.Fatalf("delete tunnel = %v", err)
		}
		if _, err := svc.SetProxied(ctx, Actor{}, "z1", "tun", false, true, false); !errors.As(err, &pe) {
			t.Fatalf("proxied tunnel = %v", err)
		}
		// a record npme did not create needs confirm
		if _, err := svc.DeleteRecord(ctx, Actor{}, "z1", "user", false, false); !errors.As(err, &pe) || pe.Reason != "foreign" {
			t.Fatalf("delete foreign = %v", err)
		}
		if _, err := svc.DeleteRecord(ctx, Actor{}, "z1", "user", true, false); err != nil {
			t.Fatalf("delete foreign with confirm = %v", err)
		}
		// npme's own record without confirm
		if r, err := svc.SetProxied(ctx, Actor{}, "z1", "mine", true, false, false); err != nil || !r.Proxied {
			t.Fatalf("proxied own = %+v, %v", r, err)
		}
		// creating a tunnel record is refused
		if _, err := svc.CreateRecord(ctx, Actor{}, "z1", RecordInput{Type: "CNAME", Name: "x", Content: "id.cfargotunnel.com"}, false); !errors.Is(err, hosts.ErrInvalid) {
			t.Fatalf("create tunnel = %v", err)
		}
		if _, ok := dns.recs["tun"]; !ok {
			t.Fatal("tunnel record changed")
		}
	})
}

func TestSyncHost(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, dns := newTest(t, s)
		in := HostSync{HostID: "h1", Instance: "i7", Prune: true, Records: []HostRecordInput{
			{Domain: "www.example.com", Content: "192.0.2.50", Proxied: true}, // own record: updated
			{Domain: "api.example.com", Content: "192.0.2.50"},                // missing: created
			{Domain: "shop.example.com", Content: "192.0.2.50"},               // hand-made record: skipped
			{Domain: "tunnel.example.com", Content: "192.0.2.50"},             // tunnel: skipped
			{Domain: "www.example.org", Content: "192.0.2.50"},                // no zone
		}}
		plan, err := svc.SyncHost(ctx, Actor{}, in, true)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"update", "create", "skip:foreign", "skip:tunnel", "skip:no_zone"}
		for i, ch := range plan {
			got := ch.Action
			if ch.Reason != "" {
				got += ":" + ch.Reason
			}
			if got != want[i] {
				t.Fatalf("plan[%d] = %s, want %s", i, got, want[i])
			}
		}
		if dns.writes != 0 {
			t.Fatal("dry run wrote")
		}
		if _, err := svc.SyncHost(ctx, Actor{}, in, false); err != nil {
			t.Fatal(err)
		}
		if r := dns.recs["mine"]; r.Content != "192.0.2.50" || !r.Proxied || r.Comment != HostComment("local", "h1") {
			t.Fatalf("own record = %+v", r)
		}
		var created Record
		for _, r := range dns.recs {
			if r.Name == "api.example.com" {
				created = r
			}
		}
		if created.Type != "A" || created.Comment != HostComment("i7", "h1") {
			t.Fatalf("created = %+v", created)
		}
		if r := dns.recs["user"]; r.Content != "198.51.100.7" || r.Comment != "by hand" {
			t.Fatalf("hand-made record changed: %+v", r)
		}
		// replace takes the hand-made record over
		in.Records = []HostRecordInput{{Domain: "shop.example.com", Content: "192.0.2.50", Replace: true}}
		in.Prune = false
		if _, err := svc.SyncHost(ctx, Actor{}, in, false); err != nil {
			t.Fatal(err)
		}
		if r := dns.recs["user"]; r.Content != "192.0.2.50" || r.Comment != HostComment("i7", "h1") {
			t.Fatalf("replaced = %+v", r)
		}
		// a domain removed from the host: prune deletes only its record
		in.Records = []HostRecordInput{{Domain: "www.example.com", Content: "192.0.2.50", Proxied: true}}
		in.Prune = true
		if _, err := svc.SyncHost(ctx, Actor{}, in, false); err != nil {
			t.Fatal(err)
		}
		if _, ok := dns.recs["user"]; ok {
			t.Fatal("pruned record kept")
		}
		if _, ok := dns.recs["mine"]; !ok {
			t.Fatal("wanted record deleted")
		}
	})
}

func TestDeleteHostRecords(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, dns := newTest(t, s)
		del, err := svc.DeleteHostRecords(ctx, Actor{}, "h1", false)
		if err != nil || len(del) != 1 || del[0].ID != "mine" {
			t.Fatalf("delete = %+v, %v", del, err)
		}
		for _, id := range []string{"tun", "user", "oth"} {
			if _, ok := dns.recs[id]; !ok {
				t.Fatalf("record %s of another owner deleted", id)
			}
		}
	})
}

func TestWriteLimit(t *testing.T) {
	svc := New(Options{})
	if !svc.take(30) || svc.take(1) {
		t.Fatal("30 writes per minute")
	}
}
