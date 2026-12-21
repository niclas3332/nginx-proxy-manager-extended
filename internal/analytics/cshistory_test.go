package analytics

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// mmdb encodes values of the MaxMind DB data section: string, uint16, uint32, uint64, []string and mmdbMap.
type mmdbMap [][2]any

type (
	u16 uint16
	u32 uint32
	u64 uint64
)

func mmdbCtrl(typ, size int) []byte {
	if typ > 7 { // extended type: type 0 in the control byte, the type minus 7 in the next byte
		return []byte{byte(size), byte(typ - 7)}
	}
	return []byte{byte(typ<<5) | byte(size)}
}

func mmdbEnc(v any) []byte {
	unsigned := func(typ int, n uint64, max int) []byte {
		var raw [8]byte
		binary.BigEndian.PutUint64(raw[:], n)
		p := raw[8-max:]
		for len(p) > 0 && p[0] == 0 {
			p = p[1:]
		}
		return append(mmdbCtrl(typ, len(p)), p...)
	}
	switch x := v.(type) {
	case string:
		if len(x) >= 29 {
			return append([]byte{2<<5 | 29, byte(len(x) - 29)}, x...)
		}
		return append(mmdbCtrl(2, len(x)), x...)
	case u16:
		return unsigned(5, uint64(x), 2)
	case u32:
		return unsigned(6, uint64(x), 4)
	case u64:
		return unsigned(9, uint64(x), 8)
	case []string:
		b := mmdbCtrl(11, len(x))
		for _, s := range x {
			b = append(b, mmdbEnc(s)...)
		}
		return b
	case mmdbMap:
		b := mmdbCtrl(7, len(x))
		for _, kv := range x {
			b = append(b, mmdbEnc(kv[0])...)
			b = append(b, mmdbEnc(kv[1])...)
		}
		return b
	}
	panic(fmt.Sprintf("mmdb: unsupported %T", v))
}

// writeMMDB writes an IPv4 database at path where prefix maps to data and every other address to nothing.
func writeMMDB(t *testing.T, path string, prefix netip.Prefix, data mmdbMap) {
	t.Helper()
	nodes := prefix.Bits()
	a := prefix.Addr().As4()
	bits := binary.BigEndian.Uint32(a[:])
	var tree []byte
	rec := func(v int) []byte { return []byte{byte(v >> 16), byte(v >> 8), byte(v)} }
	for i := range nodes {
		next := i + 1
		if i == nodes-1 {
			next = nodes + 16 // data pointer to offset 0 of the data section
		}
		left, right := nodes, nodes // nodes = no data
		if bits&(1<<(31-i)) != 0 {
			right = next
		} else {
			left = next
		}
		tree = append(tree, rec(left)...)
		tree = append(tree, rec(right)...)
	}
	out := append(tree, make([]byte, 16)...)
	out = append(out, mmdbEnc(data)...)
	out = append(out, "\xab\xcd\xefMaxMind.com"...)
	out = append(out, mmdbEnc(mmdbMap{
		{"binary_format_major_version", u16(2)}, {"binary_format_minor_version", u16(0)}, {"build_epoch", u64(1)},
		{"database_type", "npme-test"}, {"description", mmdbMap{{"en", "test"}}}, {"ip_version", u16(4)},
		{"languages", []string{"en"}}, {"node_count", u32(nodes)}, {"record_size", u16(24)},
	})...)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// testGeo is a GeoIP with 203.0.113.0/24 in DE, AS64500 "Example Net".
func testGeo(t *testing.T) *GeoIP {
	t.Helper()
	dir := t.TempDir()
	p := netip.MustParsePrefix("203.0.113.0/24")
	writeMMDB(t, filepath.Join(dir, "city.mmdb"), p, mmdbMap{{"country", mmdbMap{{"iso_code", "DE"}}}})
	writeMMDB(t, filepath.Join(dir, "asn.mmdb"), p, mmdbMap{{"autonomous_system_number", u32(64500)},
		{"autonomous_system_organization", "Example Net"}})
	g := NewGeoIP()
	if err := g.Load(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	if got := g.Lookup(netip.MustParseAddr("203.0.113.7")); got.Country != "DE" || got.ASN != 64500 || got.ASNOrg != "Example Net" {
		t.Fatalf("test GeoIP lookup %+v", got)
	}
	return g
}

type csRowView struct {
	ID, DecisionID, EndedAt int64
	Value, Reason, Country  string
	ASN                     int64
}

func csRows(t *testing.T, d *DB) []csRowView {
	t.Helper()
	rs, err := d.R.Query("SELECT id, decision_id, ended_at, value, end_reason, country, asn FROM an_cs_decisions ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	var out []csRowView
	for rs.Next() {
		var r csRowView
		if err := rs.Scan(&r.ID, &r.DecisionID, &r.EndedAt, &r.Value, &r.Reason, &r.Country, &r.ASN); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestCSHistory(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		ctx := context.Background()
		d := openTestDB(t, driver, dsn)
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		h := NewCSHistory(d, w, testGeo(t), clock, nil)
		key, lapi := CSLAPIKey("HTTP://CrowdSec:8080/", []string{"crowdsec", "CAPI"})
		if k2, l2 := CSLAPIKey("http://crowdsec:8080", []string{"CAPI", "crowdsec"}); k2 != key || l2 != "http://crowdsec:8080" || lapi != l2 || len(key) != 16 {
			t.Fatalf("lapi key %q %q / %q %q", key, lapi, k2, l2)
		}
		capi := func(id int64, v string) CSDecision {
			return CSDecision{ID: id, Origin: "CAPI", Scenario: "crowdsecurity/http-probing", Scope: "Ip", Type: "ban", Value: v,
				Until: now.Add(7 * 24 * time.Hour), Applied: true}
		}
		apply := func(dl CSDelta) {
			t.Helper()
			dl.LAPIKey, dl.LAPI, dl.At = key, lapi, now
			if err := h.apply(ctx, dl); err != nil {
				t.Fatal(err)
			}
		}

		// Review Focus 5: the community list refresh deletes the decisions and adds the same values with new IDs
		apply(CSDelta{Full: true, New: []CSDecision{capi(1, "203.0.113.1"), capi(2, "198.51.100.2"), capi(3, "198.51.100.3")}})
		now = now.Add(2 * time.Hour)
		apply(CSDelta{Ended: []CSEnded{{1, CSEndDeleted}, {2, CSEndDeleted}, {3, CSEndDeleted}},
			New: []CSDecision{capi(11, "203.0.113.1"), capi(12, "198.51.100.2"), capi(13, "198.51.100.3")}})
		rows := csRows(t, d)
		if len(rows) != 3 {
			t.Fatalf("rows after the refresh %+v", rows)
		}
		for i, r := range rows {
			if r.EndedAt != 0 || r.DecisionID != int64(11+i) {
				t.Fatalf("row %d after the refresh %+v", i, r)
			}
		}
		if r := rows[0]; r.Country != "DE" || r.ASN != 64500 {
			t.Fatalf("GeoIP of 203.0.113.1: %+v", r)
		}

		// a cscli ban deleted by the LAPI ends as deleted; a full answer without a value ends it as gone
		cscli := CSDecision{ID: 20, Origin: "cscli", Scenario: "manual 'ban' from 'x'", Scope: "Ip", Type: "ban", Value: "192.0.2.20",
			Until: now.Add(4 * time.Hour), Applied: true}
		apply(CSDelta{New: []CSDecision{cscli}})
		now = now.Add(time.Minute)
		apply(CSDelta{Ended: []CSEnded{{20, CSEndDeleted}}})
		now = now.Add(time.Minute)
		apply(CSDelta{Full: true, New: []CSDecision{capi(11, "203.0.113.1"), capi(12, "198.51.100.2")}})
		rows = csRows(t, d)
		if len(rows) != 4 || rows[3].Value != "192.0.2.20" || rows[3].Reason != CSEndDeleted || rows[3].EndedAt != now.Add(-time.Minute).UnixMilli() {
			t.Fatalf("cscli row %+v", rows)
		}
		if rows[2].Value != "198.51.100.3" || rows[2].Reason != CSEndGone || rows[2].EndedAt != now.UnixMilli() || rows[0].EndedAt != 0 {
			t.Fatalf("gone row %+v", rows)
		}

		// Observe: a request refused by a CrowdSec marker counts for its host after the flush
		h.Observe(&Request{TS: now.UnixMilli(), HostID: "h1", Status: 444, Blocked: BlockedCrowdSec})
		h.Observe(&Request{TS: now.UnixMilli(), HostID: "h1", Status: 444, Blocked: BlockedScanner})
		h.Count(CSAppSecBlock, "")
		if err := h.flushCounts(ctx); err != nil {
			t.Fatal(err)
		}
		sum, err := h.Summary(ctx, now.Add(-24*time.Hour), now.Add(time.Minute), "hour")
		if err != nil {
			t.Fatal(err)
		}
		k := sum.KPIs
		if k.Refused != 1 || k.AppSecBlocks != 1 || k.ActiveBans != 2 || k.NewBans != 4 || len(sum.Hosts) != 1 || sum.Hosts[0] != (CSCount{"h1", 1}) {
			t.Fatalf("summary %+v", sum)
		}
		if len(sum.Countries) != 1 || sum.Countries[0] != (CSCount{"DE", 1}) || len(sum.ASNs) != 1 || sum.ASNs[0].Org != "Example Net" {
			t.Fatalf("top lists %+v %+v", sum.Countries, sum.ASNs)
		}
		if len(sum.BansOverTime) != 2 || sum.BansOverTime[0].OriginClass != "capi" || sum.BansOverTime[1].OriginClass != "cscli" ||
			len(sum.BansOverTime[0].Points) != 25 {
			t.Fatalf("bans over time %+v", sum.BansOverTime)
		}
		active := true
		page, err := h.List(ctx, CSFilter{Active: &active, Q: "203.0.113", Limit: 1})
		if err != nil || len(page.Items) != 1 || page.Items[0].ASNOrg != "Example Net" || page.NextCursor != "" {
			t.Fatalf("list %+v %v", page, err)
		}

		// prune drops the rows ended or last seen 31 days ago and keeps a new one
		now = now.Add(31 * 24 * time.Hour)
		apply(CSDelta{New: []CSDecision{capi(30, "198.51.100.30")}})
		if err := h.prune(ctx); err != nil {
			t.Fatal(err)
		}
		if rows := csRows(t, d); len(rows) != 1 || rows[0].Value != "198.51.100.30" {
			t.Fatalf("rows after prune %+v", rows)
		}
	})
}
