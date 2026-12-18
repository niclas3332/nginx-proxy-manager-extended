package analytics

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

const firefoxUA = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"

// collectorDoc builds a document from JSON text values; a value that is not
// valid JSON is used as a JSON string.
func collectorDoc(t *testing.T, kv map[string]string) CollectorDoc {
	t.Helper()
	d := CollectorDoc{}
	for k, v := range kv {
		if json.Valid([]byte(v)) {
			d[k] = json.RawMessage(v)
			continue
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		d[k] = b
	}
	return d
}

func TestHistoryRow(t *testing.T) {
	salt := []byte("fake-salt-0123456789abcdef012345")
	snap := &Snapshot{Hosts: map[string]HostInfo{"h1": {Name: "a", Domains: []string{"a.example.test"}}}}
	full := DefaultSettings()
	full.Privacy = "full"
	base := func() map[string]string {
		return map[string]string{
			"timestamp":              `"2026-03-29T01:59:59.999+01:00"`,
			"status":                 `"200"`,
			"bytes_sent":             `"1234"`,
			"body_bytes_sent":        `"1000"`,
			"request_time":           `"0.123"`,
			"remote_addr":            `"198.51.100.2"`,
			"cf_connecting_ip":       `"203.0.113.7"`,
			"http_host":              `"a.example.test"`,
			"request_method":         `"GET"`,
			"request_uri":            `"/a;jsessionid=x?token=fake&x=1"`,
			"http_user_agent":        `"` + firefoxUA + `"`,
			"http_referer":           `"https://ref.example.com/p?secret=fake-secret-value-123&q=1"`,
			"upstream":               `"192.0.2.10:8080"`,
			"upstream_response_time": `"0.100"`,
			"request_id":             `"req-1"`,
			"cf_ray":                 `"-"`,
			"cf_ipcountry":           `"FR"`,
			"geoip2_country_code":    `null`,
		}
	}
	with := func(changes map[string]string) map[string]string {
		m := base()
		for k, v := range changes {
			if v == "" {
				delete(m, k)
				continue
			}
			m[k] = v
		}
		return m
	}
	run := func(t *testing.T, kv map[string]string, s Settings) (Row, time.Time, bool) {
		t.Helper()
		r, ts, ok, err := HistoryRow(collectorDoc(t, kv), HistoryInput{HostID: "h1", Snap: snap, Settings: s, Salt: salt})
		if err != nil {
			t.Fatal(err)
		}
		return r, ts, ok
	}

	ref, ts, ok := run(t, base(), full)
	if !ok {
		t.Fatal("base doc skipped")
	}
	if want := time.Date(2026, 3, 29, 0, 59, 59, 999e6, time.UTC); !ts.Equal(want) || ref.TS != want.UnixMilli() {
		t.Fatalf("ts = %v / %d, want %v", ts, ref.TS, want)
	}
	if ref.IP != "203.0.113.7" || ref.IPState != 0 || ref.Path != "/a" || ref.Query != "x=1" || ref.Domain != "a.example.test" ||
		ref.Status != 200 || ref.BytesOut != 1234 || ref.BytesIn != 0 || ref.RequestMS != 123 || ref.UpstreamMS != 100 ||
		ref.UpstreamAddr != "192.0.2.10:8080" || ref.UpstreamError || ref.Country != "FR" || ref.Bot ||
		ref.Referrer != "https://ref.example.com/p?q=1" || ref.ReferrerDomain != "ref.example.com" || ref.CFRay != "" ||
		ref.RequestID != "req-1" || ref.HostID != "h1" || ref.Method != "GET" {
		t.Fatalf("base row = %+v", ref)
	}
	if want := VisitorHash(salt, "203.0.113.7", firefoxUA, "a.example.test"); ref.Visitor != want {
		t.Fatalf("visitor = %d, want %d", ref.Visitor, want)
	}

	cases := []struct {
		name  string
		kv    map[string]string
		s     func(*Settings)
		skip  bool
		check func(t *testing.T, r Row)
	}{
		{name: "numbers", kv: with(map[string]string{"status": "200", "bytes_sent": "1234", "request_time": "0.123"}),
			check: func(t *testing.T, r Row) {
				if r != ref {
					t.Fatalf("row = %+v, want %+v", r, ref)
				}
			}},
		{name: "remote_addr without cf ip", kv: with(map[string]string{"cf_connecting_ip": "null"}),
			check: func(t *testing.T, r Row) {
				if r.IP != "198.51.100.2" {
					t.Fatalf("ip = %q", r.IP)
				}
			}},
		{name: "502 without upstream", kv: with(map[string]string{"status": "502", "upstream": "", "upstream_response_time": `"-"`}),
			check: func(t *testing.T, r Row) {
				if !r.UpstreamError || r.UpstreamMS != -1 || r.UpstreamAddr != "" || r.UpstreamStatus != 0 {
					t.Fatalf("row = %+v", r)
				}
			}},
		{name: "body_bytes_sent fallback", kv: with(map[string]string{"bytes_sent": `""`}),
			check: func(t *testing.T, r Row) {
				if r.BytesOut != 1000 {
					t.Fatalf("bytes out = %d", r.BytesOut)
				}
			}},
		{name: "anonymous", s: func(s *Settings) { s.Privacy = "anonymous" },
			check: func(t *testing.T, r Row) {
				if r.IP != "203.0.113.0/24" || r.IPState != 1 || r.Visitor != ref.Visitor {
					t.Fatalf("row = %+v", r)
				}
			}},
		{name: "no_ip", s: func(s *Settings) { s.Privacy = "no_ip" },
			check: func(t *testing.T, r Row) {
				if r.IP != "" || r.IPState != 2 {
					t.Fatalf("row = %+v", r)
				}
			}},
		{name: "anonymize_after already due", s: func(s *Settings) { s.Privacy = "anonymize_after" },
			check: func(t *testing.T, r Row) {
				if r.IP != "203.0.113.0/24" || r.IPState != 1 || r.IPAnonAt != ref.TS+7*dayMS {
					t.Fatalf("row = %+v", r)
				}
			}},
		{name: "off", s: func(s *Settings) { s.Privacy = "off" }, skip: true},
		{name: "bot dropped", kv: with(map[string]string{"http_user_agent": `"curl/8.5.0"`}), s: func(s *Settings) { s.Bots = "drop" }, skip: true},
		{name: "bot stored", kv: with(map[string]string{"http_user_agent": `"curl/8.5.0"`}),
			check: func(t *testing.T, r Row) {
				if !r.Bot || r.Device != "bot" {
					t.Fatalf("row = %+v", r)
				}
			}},
		{name: "doc geo", kv: with(map[string]string{"geoip2_country_code": `"DE"`, "geoip2_city_name": `"Berlin"`,
			"geoip2_data_subdivision_1_name": `"Land Berlin"`, "geoip2_asn_number": "64500", "geoip2_asn_org": `"Example Net"`}),
			check: func(t *testing.T, r Row) {
				if r.Country != "DE" || r.City != "Berlin" || r.Region != "Land Berlin" || r.ASN != 64500 || r.ASNOrg != "Example Net" {
					t.Fatalf("geo = %+v", r.Geo)
				}
			}},
		{name: "same visitor on another path", kv: with(map[string]string{"request_uri": `"/other"`}),
			check: func(t *testing.T, r Row) {
				if r.Visitor != ref.Visitor || r.Path != "/other" {
					t.Fatalf("row = %+v", r)
				}
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			kv := c.kv
			if kv == nil {
				kv = base()
			}
			s := full
			if c.s != nil {
				c.s(&s)
			}
			r, _, ok := run(t, kv, s)
			if ok == c.skip {
				t.Fatalf("stored = %v, want %v", ok, !c.skip)
			}
			if c.check != nil {
				c.check(t, r)
			}
		})
	}

	if _, _, _, err := HistoryRow(collectorDoc(t, with(map[string]string{"timestamp": `"03/Dec/2026:19:00:38 +0100"`})),
		HistoryInput{HostID: "h1", Snap: snap, Settings: full, Salt: salt}); err == nil {
		t.Fatal("timestamp without RFC 3339 layout accepted")
	}
}

func TestHistoryClosesDays(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		settings := DefaultSettings()
		settings.RawRetentionDays = 1
		j := NewJobs(d, w, func() time.Time { return now }, func() Settings { return settings }, nil)

		closed := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
		if err := w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
			if err := setKV(ctx, d, tx, kvClosedDay, "2026-12-10"); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, d.Rebind("INSERT INTO an_visitors_day (day, host_id, domain_id, visitors) VALUES (?, ?, ?, ?)"),
				closed.UnixMilli(), "h1", 1, 42)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		day1 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
		day2 := day1.AddDate(0, 0, 1)
		release := j.HoldRetention(day1.UnixMilli(), day1.AddDate(0, 0, 2).UnixMilli())
		rows := []struct {
			day     time.Time
			visitor int64
		}{{day1, 1}, {day1, 2}, {day1, 2}, {day2, 3}, {day2, 4}}
		for i, r := range rows {
			row := Row{Request: Request{TS: r.day.Add(time.Duration(i+1) * time.Hour).UnixMilli(), HostID: "h1",
				Domain: "a.example.test", Method: "GET", Path: "/", Status: 200}, Visitor: r.visitor}
			if err := w.EnqueueWait(ctx, row); err != nil {
				t.Fatal(err)
			}
		}

		j.Lock()
		syncWriter(t, w)
		if err := j.Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		for _, day := range []time.Time{day1, day2} {
			if err := j.CloseDay(ctx, day); err != nil {
				t.Fatal(err)
			}
		}
		j.Unlock()

		count := func(q string, args ...any) int64 {
			t.Helper()
			var n int64
			if err := d.R.QueryRowContext(ctx, d.Rebind(q), args...).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		checkDays := func() {
			t.Helper()
			for _, c := range []struct {
				day                time.Time
				requests, visitors int64
			}{{day1, 3, 2}, {day2, 2, 2}} {
				if n := count("SELECT COALESCE(SUM(requests), 0) FROM an_rollup_day WHERE bucket = ?", c.day.UnixMilli()); n != c.requests {
					t.Fatalf("%s requests = %d, want %d", c.day.Format(time.DateOnly), n, c.requests)
				}
				if n := count("SELECT COALESCE(SUM(visitors), 0) FROM an_visitors_day WHERE day = ?", c.day.UnixMilli()); n != c.visitors {
					t.Fatalf("%s visitors = %d, want %d", c.day.Format(time.DateOnly), n, c.visitors)
				}
			}
			if n := count("SELECT COALESCE(SUM(visitors), 0) FROM an_visitors_day WHERE day = ?", closed.UnixMilli()); n != 42 {
				t.Fatalf("visitors of the closed day = %d, want 42", n)
			}
			var v string
			if err := d.R.QueryRowContext(ctx, d.Rebind("SELECT value FROM an_kv WHERE key = ?"), kvClosedDay).Scan(&v); err != nil {
				t.Fatal(err)
			}
			if v != "2026-12-10" {
				t.Fatalf("%s = %s, want 2026-12-10", kvClosedDay, v)
			}
		}
		checkDays()

		if err := j.Retention(ctx); err != nil {
			t.Fatal(err)
		}
		if n := count("SELECT COUNT(*) FROM an_requests"); n != 5 {
			t.Fatalf("raw rows while held = %d, want 5", n)
		}
		release()
		release() // a second call does nothing
		if err := j.Retention(ctx); err != nil {
			t.Fatal(err)
		}
		if n := count("SELECT COUNT(*) FROM an_requests"); n != 0 {
			t.Fatalf("raw rows after release = %d, want 0", n)
		}
		checkDays()
	})
}
