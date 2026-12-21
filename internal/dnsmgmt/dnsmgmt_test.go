package dnsmgmt

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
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
	recs     map[string]Record
	next     int
	writes   int
	comments int // SetComment calls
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
func (f *fakeDNS) SetComment(_ context.Context, _, id, c string) (Record, error) {
	f.writes++
	f.comments++
	r := f.recs[id]
	r.Comment = c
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
		NewProvider: func(string, map[string]string) (Provider, error) { return dns, nil },
		HostIDs:     func(context.Context) (map[string]bool, error) { return map[string]bool{"h1": true, "h2": true}, nil }})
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
		in := HostSync{HostID: "h1", Prune: true, Records: []HostRecordInput{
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
		inst, err := svc.InstallationID(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if r := dns.recs["mine"]; r.Content != "192.0.2.50" || !r.Proxied || r.Comment != HostComment(inst, "h1") {
			t.Fatalf("own record = %+v", r)
		}
		var created Record
		for _, r := range dns.recs {
			if r.Name == "api.example.com" {
				created = r
			}
		}
		if created.Type != "A" || created.Comment != HostComment(inst, "h1") {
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
		if r := dns.recs["user"]; r.Content != "192.0.2.50" || r.Comment != HostComment(inst, "h1") {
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
		del, err := svc.DeleteHostRecords(ctx, Actor{}, "h1", false, false)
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

// A caller without the right to delete records: prune keeps the stale records (action keep) and replace is ignored.
// A wildcard tunnel record one level up is not shadowed without replace.
func TestSyncHostDenyDeleteAndWildcardTunnel(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, dns := newTest(t, s)
		dns.recs["wtun"] = Record{ID: "wtun", Type: "CNAME", Name: "*.apps.example.com", Content: "abc.cfargotunnel.com", Proxied: true}
		in := HostSync{HostID: "h1", Prune: true, DenyDelete: true, Records: []HostRecordInput{
			{Domain: "shop.example.com", Content: "192.0.2.50", Replace: true},
			{Domain: "app.apps.example.com", Content: "192.0.2.50"},
		}}
		plan, err := svc.SyncHost(ctx, Actor{}, in, false)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"skip:foreign", "skip:tunnel", "keep:delete_not_allowed"}
		if len(plan) != len(want) {
			t.Fatalf("plan = %+v", plan)
		}
		for i, ch := range plan {
			if got := ch.Action + ":" + ch.Reason; got != want[i] {
				t.Errorf("plan[%d] = %s, want %s", i, got, want[i])
			}
		}
		if dns.writes != 0 {
			t.Fatalf("%d writes, want none", dns.writes)
		}
		if _, ok := dns.recs["mine"]; !ok {
			t.Fatal("stale record deleted without the right to delete")
		}
		// with replace the host may take the name from the wildcard tunnel (the tunnel record itself stays)
		in = HostSync{HostID: "h1", Records: []HostRecordInput{{Domain: "app.apps.example.com", Content: "192.0.2.50", Replace: true}}}
		plan, err = svc.SyncHost(ctx, Actor{}, in, false)
		if err != nil || plan[0].Action != ActionCreate {
			t.Fatalf("replace under a wildcard tunnel = %+v, %v", plan, err)
		}
		if _, ok := dns.recs["wtun"]; !ok {
			t.Fatal("tunnel record changed")
		}
	})
}

func TestManagedMarker(t *testing.T) {
	for comment, want := range map[string]bool{
		"npme": true, HostComment("local", "h1"): true, "npme: old box": false, "npme:": false, "npme:a:b:c": false, "by hand": false,
	} {
		if got := (Record{Comment: comment}).Managed(); got != want {
			t.Errorf("Managed(%q) = %v, want %v", comment, got, want)
		}
	}
}

func TestWriteLimitPerCaller(t *testing.T) {
	svc := New(Options{})
	one := Actor{Principal: authz.Principal{Kind: authz.PrincipalToken, TokenID: "t1", RootTokenID: "t1"}}
	two := Actor{Principal: authz.Principal{Kind: authz.PrincipalToken, TokenID: "t2", RootTokenID: "t2"}}
	if !svc.takeFor(one, 20) || svc.takeFor(one, 1) {
		t.Fatal("20 writes per minute per caller")
	}
	if !svc.takeFor(two, 10) || svc.takeFor(two, 1) {
		t.Fatal("30 writes per minute per instance")
	}
}

// The limits count operations: a sync with 25 record changes is one operation; more than 50 changes is refused.
func TestSyncHostCountsOnce(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, dns := newTest(t, s)
		a := Actor{Principal: authz.Principal{Kind: authz.PrincipalToken, TokenID: "t1", RootTokenID: "t1"}}
		recs := func(n int) []HostRecordInput {
			var out []HostRecordInput
			for i := range n {
				out = append(out, HostRecordInput{Domain: fmt.Sprintf("n%d.example.com", i), Content: "192.0.2.50"})
			}
			return out
		}
		if _, err := svc.SyncHost(ctx, a, HostSync{HostID: "h9", Records: recs(51)}, true); !errors.Is(err, ErrTooManyChanges) {
			t.Fatalf("51 changes = %v, want ErrTooManyChanges", err)
		}
		if _, err := svc.SyncHost(ctx, a, HostSync{HostID: "h9", Records: recs(25)}, false); err != nil {
			t.Fatalf("25 changes = %v", err)
		}
		if dns.writes != 25 {
			t.Fatalf("writes = %d, want 25", dns.writes)
		}
		// one operation used: 19 more fit for this caller, the 20th does not
		if !svc.takeFor(a, 19) || svc.takeFor(a, 1) {
			t.Fatal("the sync counted more than one operation")
		}
	})
}

// Marker per installation: a sync writes npme:<installation id>:<host id>; a legacy npme:local: record of an own host is
// adopted and only its comment is rewritten (content, proxied, TTL and tags stay); a legacy record of a host this
// installation does not have and another installation's record are never taken or pruned (foreign).
func TestInstallationMarker(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, dns := newTest(t, s)
		inst, err := svc.InstallationID(ctx)
		if err != nil || inst == "" || inst == LegacyInstallation {
			t.Fatalf("installation ID = %q, %v", inst, err)
		}
		if again, _ := s.InstallationID(ctx); again != inst {
			t.Fatalf("installation ID changed: %q → %q", inst, again)
		}
		dns.recs["mine"] = Record{ID: "mine", Type: "A", Name: "www.example.com", Content: "192.0.2.1", TTL: 300, Proxied: true,
			Tags: []string{"team:web"}, Comment: HostComment(LegacyInstallation, "h1")}
		dns.recs["gone"] = Record{ID: "gone", Type: "A", Name: "old.example.com", Content: "192.0.2.1", Comment: HostComment(LegacyInstallation, "h9")}
		dns.recs["away"] = Record{ID: "away", Type: "A", Name: "away.example.com", Content: "192.0.2.1", Comment: HostComment("0123456789abcdef", "h1")}
		dns.recs["peer"] = Record{ID: "peer", Type: "A", Name: "peer.example.com", Content: "192.0.2.1", Comment: HostComment("0123456789abcdef", "h1")}

		// the host's records: the legacy one of h1 counts, the other installation's record for the same host ID does not
		recs, _, err := svc.HostRecords(ctx, "h1")
		if err != nil || len(recs) != 1 || recs[0].ID != "mine" || !recs[0].Mine {
			t.Fatalf("host records = %+v, %v", recs, err)
		}
		if recs, _, _ := svc.HostRecords(ctx, "h9"); len(recs) != 0 {
			t.Fatalf("legacy record of an unknown host counted: %+v", recs)
		}

		in := HostSync{HostID: "h1", Prune: true, Records: []HostRecordInput{
			{Domain: "www.example.com", Content: "192.0.2.1", KeepProxied: true}, // legacy own record: only the marker changes
			{Domain: "api.example.com", Content: "192.0.2.1"},                    // new record with the installation's marker
			{Domain: "peer.example.com", Content: "192.0.2.1"},                   // another installation's record: skipped
			{Domain: "old.example.com", Content: "192.0.2.1"},                    // legacy record of an unknown host: skipped
		}}
		plan, err := svc.SyncHost(ctx, Actor{}, in, false)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"update:", "create:", "skip:foreign", "skip:foreign"}
		if len(plan) != len(want) {
			t.Fatalf("plan = %+v", plan)
		}
		for i, ch := range plan {
			if got := ch.Action + ":" + ch.Reason; got != want[i] {
				t.Errorf("plan[%d] = %s, want %s", i, got, want[i])
			}
		}
		r := dns.recs["mine"]
		if r.Comment != HostComment(inst, "h1") || r.Content != "192.0.2.1" || !r.Proxied || r.TTL != 300 || len(r.Tags) != 1 || dns.comments != 1 {
			t.Fatalf("legacy record after the sync = %+v (%d comment patches)", r, dns.comments)
		}
		for _, x := range dns.recs {
			if x.Name == "api.example.com" && x.Comment != HostComment(inst, "h1") {
				t.Fatalf("created = %+v", x)
			}
		}
		// prune touched neither the other installation's record (also not "away", not wanted) nor the unknown legacy one
		for _, id := range []string{"away", "peer", "gone"} {
			if _, ok := dns.recs[id]; !ok {
				t.Fatalf("record %s pruned", id)
			}
		}
		if dns.recs["peer"].Comment != HostComment("0123456789abcdef", "h1") || dns.recs["gone"].Comment != HostComment(LegacyInstallation, "h9") {
			t.Fatal("foreign markers changed")
		}
		// a second sync changes nothing: the marker is the installation's now
		writes := dns.writes
		if _, err := svc.SyncHost(ctx, Actor{}, in, false); err != nil || dns.writes != writes {
			t.Fatalf("second sync wrote %d, %v", dns.writes-writes, err)
		}
		// the DNS page asks before changing another installation's record or an unknown legacy one
		var pe *ProtectedError
		for _, id := range []string{"peer", "gone"} {
			if _, err := svc.DeleteRecord(ctx, Actor{}, "z1", id, false, false); !errors.As(err, &pe) || pe.Reason != "foreign" {
				t.Fatalf("delete %s without confirm = %v", id, err)
			}
		}
		// deleting the host's records leaves the other installation's records of the same host ID
		del, err := svc.DeleteHostRecords(ctx, Actor{}, "h1", true, false)
		if err != nil || len(del) != 2 {
			t.Fatalf("delete host records = %+v, %v", del, err)
		}
		if _, ok := dns.recs["peer"]; !ok {
			t.Fatal("another installation's record deleted")
		}
	})
}

// Disaster recovery: records with the ID of a restored backup (store.PreviousInstallationIDs) are taken over for this
// installation's hosts like legacy npme:local: records and stay foreign for other hosts. Comment-only rewrites do not
// count against MaxSyncChanges.
func TestPreviousInstallationMarker(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, dns := newTest(t, s)
		const old = "00000000000000ab"
		if err := s.KVSet(ctx, store.PreviousInstallationIDsKey, store.MergePreviousInstallationIDs("", "", []string{old})); err != nil {
			t.Fatal(err)
		}
		var in HostSync
		in.HostID = "h1"
		for i := range 60 {
			id, name := fmt.Sprintf("o%d", i), fmt.Sprintf("n%d.example.com", i)
			dns.recs[id] = Record{ID: id, Type: "A", Name: name, Content: "192.0.2.50", Comment: HostComment(old, "h1")}
			in.Records = append(in.Records, HostRecordInput{Domain: name, Content: "192.0.2.50"})
		}
		dns.recs["unknown"] = Record{ID: "unknown", Type: "A", Name: "x.example.com", Content: "192.0.2.50", Comment: HostComment(old, "h9")}
		in.Records = append(in.Records, HostRecordInput{Domain: "x.example.com", Content: "192.0.2.50"})
		plan, err := svc.SyncHost(ctx, Actor{}, in, false)
		if err != nil {
			t.Fatalf("60 marker rewrites = %v", err)
		}
		if last := plan[len(plan)-1]; last.Action != ActionSkip || last.Reason != ReasonForeign {
			t.Fatalf("record of an unknown host = %+v", last)
		}
		inst, _ := svc.InstallationID(ctx)
		if dns.comments != 60 || dns.recs["o7"].Comment != HostComment(inst, "h1") || dns.recs["unknown"].Comment != HostComment(old, "h9") {
			t.Fatalf("%d comment patches, o7 %+v, unknown %+v", dns.comments, dns.recs["o7"], dns.recs["unknown"])
		}
	})
}

// A host record that points to a private address is never proxied, and a record npme did not create that already
// points to the wanted private address (at the name, else a wildcard one level up) is left as it is.
func TestSyncHostPrivateAddress(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, dns := newTest(t, s)
		dns.recs["wild"] = Record{ID: "wild", Type: "A", Name: "*.local.example.com", Content: "192.168.1.9"}
		dns.recs["byhand"] = Record{ID: "byhand", Type: "A", Name: "nas.example.com", Content: "192.168.1.9", Comment: "by hand"}
		dns.recs["proxlan"] = Record{ID: "proxlan", Type: "A", Name: "www.example.com", Content: "192.168.1.9", Proxied: true,
			Comment: HostComment("local", "h1")}
		delete(dns.recs, "mine")
		before := dns.writes
		changes, err := svc.SyncHost(ctx, Actor{}, HostSync{HostID: "h1", Records: []HostRecordInput{
			{Domain: "npme.local.example.com", Content: "192.168.1.9", KeepProxied: true},
			{Domain: "nas.example.com", Content: "192.168.1.9"},
			{Domain: "www.example.com", Content: "192.168.1.9", KeepProxied: true},
			{Domain: "new.example.com", Content: "192.168.1.9", Proxied: true},
			{Domain: "pub.example.com", Content: "198.51.100.20", Proxied: true, NoProxy: true},
			{Domain: "cloud.example.com", Content: "198.51.100.20", Proxied: true},
		}}, false)
		if err != nil {
			t.Fatal(err)
		}
		want := []struct{ action, reason, note string }{
			{ActionUnchanged, ReasonPointsAlready, NoteProxyOff}, // the wildcard already points there
			{ActionUnchanged, ReasonPointsAlready, NoteProxyOff}, // a record by hand already points there
			{ActionUpdate, "", NoteProxyOff},                     // the host's own proxied record: proxy turned off
			{ActionCreate, "", NoteProxyOff},
			{ActionCreate, "", NoteProxyOff}, // NoProxy (a local-only host)
			{ActionCreate, "", ""},           // a public host keeps its proxy choice
		}
		for i, w := range want {
			c := changes[i]
			if c.Action != w.action || c.Reason != w.reason || c.Note != w.note {
				t.Errorf("%s: %s/%s/%s, want %s/%s/%s", c.Domain, c.Action, c.Reason, c.Note, w.action, w.reason, w.note)
			}
		}
		if dns.recs["proxlan"].Proxied {
			t.Error("the host's LAN record is still proxied")
		}
		for _, r := range dns.recs {
			switch r.Name {
			case "new.example.com", "pub.example.com":
				if r.Proxied {
					t.Errorf("%s created proxied", r.Name)
				}
			case "cloud.example.com":
				if !r.Proxied {
					t.Error("public record lost its proxy")
				}
			}
		}
		if n := dns.writes - before; n != 4 {
			t.Errorf("writes = %d, want 4 (wildcard and hand-made record untouched)", n)
		}
		if dns.recs["byhand"].Comment != "by hand" || dns.recs["wild"].Comment != "" {
			t.Error("a record npme did not create was changed")
		}
		// a public address never counts as "already there": a hand-made public record stays in the way
		changes, err = svc.SyncHost(ctx, Actor{}, HostSync{HostID: "h1", Records: []HostRecordInput{{Domain: "shop.example.com", Content: "198.51.100.7"}}}, true)
		if err != nil || changes[0].Action != ActionSkip || changes[0].Reason != ReasonForeign {
			t.Errorf("public foreign record = %+v, %v", changes, err)
		}
	})
}
