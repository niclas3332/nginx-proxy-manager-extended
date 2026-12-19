package analytics

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// Requests through a proxy no profile trusted are stored with the proxy's address and the client address it named;
// once a profile trusts the proxy, FixForwarded moves them to the client address, its country, the rollups and the
// top lists of the closed day.
func TestFixForwarded(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		salts := NewSalts(w, clock)
		if err := salts.Rotate(ctx); err != nil {
			t.Fatal(err)
		}
		p := NewPipeline(w, nil, metrics.New(), salts, clock, nil)
		p.SetHosts(&Snapshot{Hosts: map[string]HostInfo{"h1": {Domains: []string{"example.com"}}}})
		const ua = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
		send := func(at time.Time, id, remote, fwd, fwdIP string) {
			b, err := json.Marshal(Line{Msec: strconvMsec(at), HostID: "h1", Host: "example.com", Method: "GET", URI: "/" + id,
				Status: "200", BytesSent: "10", RequestLength: "1", RequestTime: "0.010", RemoteAddr: remote, UA: ua,
				RequestID: id, TrustedProxy: "0", Fwd: fwd, FwdIP: fwdIP})
			if err != nil {
				t.Fatal(err)
			}
			p.Handle(append([]byte("<190>Dec 16 12:00:00 npme: "), b...))
		}
		yesterday := now.Add(-20 * time.Hour)
		send(yesterday, "old", "192.0.2.200", "cf", "198.51.100.7")
		send(now.Add(-5*time.Minute), "new", "192.0.2.200", "cf", "203.0.113.9")
		send(now.Add(-5*time.Minute), "xff", "192.0.2.200", "xff", "203.0.113.9")   // the profile reads CF-Connecting-IP
		send(now.Add(-5*time.Minute), "other", "192.0.2.50", "cf", "203.0.113.9")   // a proxy no profile trusts
		send(now.Add(-5*time.Minute), "bad", "192.0.2.200", "cf", "203.0.113.9:80") // not an address: nothing stored
		syncWriter(t, w)
		j := NewJobs(d, w, clock, nil, nil)
		if err := j.Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		if err := j.CloseDays(ctx); err != nil {
			t.Fatal(err)
		}

		st := hosts.State{
			Hosts: []hosts.Host{{ID: "h1", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"example.com"}}},
			Profiles: []hosts.ProxyProfile{{ID: "p1", Header: "CF-Connecting-IP", CIDRs: []string{"192.0.2.200/32"}, Enabled: true},
				{ID: "p2", Header: "X-Forwarded-For", CIDRs: []string{"192.0.2.0/24"}, Enabled: false}},
		}
		lookup := func(a netip.Addr) Geo {
			return map[string]Geo{"198.51.100.7": {Country: "DE", ASN: 64500, ASNOrg: "Example DE"}, "203.0.113.9": {Country: "FR"}}[a.String()]
		}
		res, err := j.FixForwarded(ctx, TrustRulesFromState(st), lookup)
		if err != nil {
			t.Fatal(err)
		}
		if res.Rows != 2 || res.Days != 1 {
			t.Fatalf("result %+v, want 2 rows and 1 day", res)
		}

		type stored struct {
			ip, fwd, country string
			asn, visitor     int64
		}
		get := func(id string) stored {
			t.Helper()
			var s stored
			if err := d.R.QueryRowContext(ctx, d.Rebind("SELECT ip, fwd_ip, country, asn, visitor FROM an_requests WHERE request_id = ?"), id).
				Scan(&s.ip, &s.fwd, &s.country, &s.asn, &s.visitor); err != nil {
				t.Fatal(id, err)
			}
			return s
		}
		var saltHex string
		if err := d.R.QueryRowContext(ctx, d.Rebind("SELECT value FROM an_kv WHERE key = ?"), saltPrefix+"2026-12-16").Scan(&saltHex); err != nil {
			t.Fatal(err)
		}
		salt, _ := hex.DecodeString(saltHex)
		for id, want := range map[string]stored{
			"old":   {ip: "198.51.100.7", country: "DE", asn: 64500, visitor: VisitorHash(salt, "192.0.2.200", ua, "example.com")}, // no salt of that day left
			"new":   {ip: "203.0.113.9", country: "FR", visitor: VisitorHash(salt, "203.0.113.9", ua, "example.com")},
			"xff":   {ip: "192.0.2.200", fwd: "203.0.113.9", visitor: VisitorHash(salt, "192.0.2.200", ua, "example.com")},
			"other": {ip: "192.0.2.50", fwd: "203.0.113.9", visitor: VisitorHash(salt, "192.0.2.50", ua, "example.com")},
			"bad":   {ip: "192.0.2.200", visitor: VisitorHash(salt, "192.0.2.200", ua, "example.com")},
		} {
			if got := get(id); got != want {
				t.Errorf("%s: %+v, want %+v", id, got, want)
			}
		}

		count := func(q string, args ...any) int64 {
			t.Helper()
			var n int64
			if err := d.R.QueryRowContext(ctx, d.Rebind(q), args...).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		day := alignDown(yesterday.UnixMilli(), dayMS)
		for _, c := range []struct {
			q    string
			args []any
			want int64
		}{
			{"SELECT COALESCE(SUM(requests), 0) FROM an_rollup_day WHERE bucket = ? AND country = 'DE'", []any{day}, 1},
			{"SELECT COUNT(*) FROM an_rollup_day WHERE bucket = ? AND country = ''", []any{day}, 0},
			{"SELECT COALESCE(SUM(requests), 0) FROM an_rollup_minute WHERE country = 'FR'", nil, 1},
			{"SELECT COALESCE(SUM(requests), 0) FROM an_rollup_minute WHERE country = ''", nil, 3},
			{"SELECT COALESCE(SUM(requests), 0) FROM an_rollup_hour", nil, 5},
			{"SELECT COALESCE(SUM(requests), 0) FROM an_top_day WHERE day = ? AND kind = 'country' AND key = 'DE'", []any{day}, 1},
			{"SELECT COALESCE(SUM(requests), 0) FROM an_top_day WHERE day = ? AND kind = 'asn' AND key = '64500'", []any{day}, 1},
			{"SELECT COUNT(*) FROM an_asns WHERE asn = 64500 AND org = 'Example DE'", nil, 1},
		} {
			if n := count(c.q, c.args...); n != c.want {
				t.Errorf("%s %v: %d, want %d", c.q, c.args, n, c.want)
			}
		}

		// a second run finds nothing left to correct
		if res, err := j.FixForwarded(ctx, TrustRulesFromState(st), lookup); err != nil || res.Rows != 0 {
			t.Fatalf("second run: %+v %v", res, err)
		}
	})
}

func strconvMsec(t time.Time) string {
	ms := t.UnixMilli()
	return fmt.Sprintf("%d.%03d", ms/1000, ms%1000)
}
