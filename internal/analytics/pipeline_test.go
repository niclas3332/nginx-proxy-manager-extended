package analytics

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

const testUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

// datagram builds a syslog datagram as nginx sends it.
func datagram(t *testing.T, hostID, ua string) []byte {
	t.Helper()
	b, err := json.Marshal(Line{
		Msec: "1765886400.123", HostID: hostID, Host: hostID + ".example", Method: "GET", URI: "/x", Status: "200",
		Proto: "HTTP/1.1", BytesSent: "100", RequestLength: "50", RequestTime: "0.010", UpstreamTime: "-",
		UpstreamAddr: "-", UpstreamStatus: "-", RemoteAddr: "203.0.113.7", RealIPRemoteAddr: "203.0.113.7",
		UA: ua, Referer: "-", Cache: "-", RequestID: "r1", TrustedProxy: "0",
	})
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte("<190>Dec 16 12:00:00 npme: "), b...)
}

func TestPrivacyLevels(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		m := metrics.New()
		w := NewWriter(d, m, nil)
		startWriter(t, w)
		const ts = int64(1765886400123)
		now := func() time.Time { return time.UnixMilli(ts) }
		p := NewPipeline(w, nil, m, NewSalts(w, now), now, nil)
		p.SetSettings(DefaultSettings()) // anonymize_after, 7 days
		levels := map[string]string{"full": "full", "anonymous": "anonymous", "anon7": "anonymize_after", "noip": "no_ip", "off": "off"}
		snap := &Snapshot{Hosts: map[string]HostInfo{}}
		for id, level := range levels {
			snap.Hosts[id] = HostInfo{Name: id, Domains: []string{id + ".example"}, Privacy: level}
		}
		p.SetHosts(snap)
		for id := range levels {
			p.Handle(datagram(t, id, testUA))
		}
		syncWriter(t, w)

		type got struct {
			ip      string
			state   int
			anonAt  int64
			visitor int64
		}
		rs, err := d.R.QueryContext(context.Background(), "SELECT host_id, ip, ip_state, ip_anon_at, visitor FROM an_requests")
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		rows := map[string]got{}
		for rs.Next() {
			var host string
			var g got
			if err := rs.Scan(&host, &g.ip, &g.state, &g.anonAt, &g.visitor); err != nil {
				t.Fatal(err)
			}
			rows[host] = g
		}
		if err := rs.Err(); err != nil {
			t.Fatal(err)
		}
		want := map[string]got{
			"full":      {ip: "203.0.113.7"},
			"anonymous": {ip: "203.0.113.0/24", state: 1},
			"anon7":     {ip: "203.0.113.7", anonAt: ts + 7*86400000},
			"noip":      {state: 2},
		}
		if len(rows) != len(want) {
			t.Fatalf("rows %+v", rows)
		}
		for host, wg := range want {
			g := rows[host]
			if g.ip != wg.ip || g.state != wg.state || g.anonAt != wg.anonAt {
				t.Errorf("%s: got %+v, want %+v", host, g, wg)
			}
		}
		if rows["noip"].visitor == 0 {
			t.Error("no_ip row has no visitor hash")
		}
		if v := metricValue(t, m, `npme_http_requests_total{host="off",status_class="2xx"}`); v != 1 {
			t.Errorf("requests of host off = %v", v)
		}
	})
}

func TestVisitorSaltPerDay(t *testing.T) {
	d := openSQLite(t)
	w := NewWriter(d, metrics.New(), nil)
	startWriter(t, w)
	day1 := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	cur := day1
	now := func() time.Time { return cur }
	salts := NewSalts(w, now)
	forTime := func(s *Salts, at time.Time) []byte {
		t.Helper()
		b, err := s.For(at.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	s1 := forTime(salts, day1.Add(-2*time.Hour))
	if len(s1) != 32 || !bytes.Equal(forTime(salts, day1), s1) {
		t.Fatal("same day gave different salts")
	}
	if !bytes.Equal(forTime(NewSalts(w, now), day1), s1) {
		t.Fatal("salt changed after restart")
	}

	cur = time.Date(2026, 12, 16, 0, 1, 0, 0, time.UTC)
	s2 := forTime(salts, cur)
	if bytes.Equal(s2, s1) {
		t.Fatal("next day uses the same salt")
	}
	late := time.Date(2026, 12, 15, 23, 59, 59, 900e6, time.UTC)
	if !bytes.Equal(forTime(salts, late), s1) || !bytes.Equal(forTime(NewSalts(w, now), late), s1) {
		t.Fatal("late row of yesterday did not get yesterday's salt")
	}

	cur = time.Date(2026, 12, 16, 0, 6, 0, 0, time.UTC)
	if err := salts.Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.R.QueryRow("SELECT COUNT(*) FROM an_kv WHERE key = 'salt:2026-12-15'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("yesterday's salt rows = %d, err %v", n, err)
	}
	if !bytes.Equal(forTime(salts, late), s2) {
		t.Fatal("row of a rotated day did not get today's salt")
	}
}

type upstreamCall struct {
	hostID string
	ts     int64
	err    bool
	ms     int64
}

type recordObserver struct{ calls []upstreamCall }

func (o *recordObserver) ObserveUpstream(hostID string, ts int64, upstreamError bool, upstreamMS int64) {
	o.calls = append(o.calls, upstreamCall{hostID, ts, upstreamError, upstreamMS})
}

func TestHandleUpstreamObserver(t *testing.T) {
	line := func(hostID, status, upstreamStatus, upstreamTime string) []byte {
		b, err := json.Marshal(Line{
			Msec: "1765886400.123", HostID: hostID, Host: "a.example", Method: "GET", URI: "/", Status: status,
			BytesSent: "1", RequestLength: "1", RequestTime: "0.050", UpstreamTime: upstreamTime,
			UpstreamAddr: "192.0.2.1:80", UpstreamStatus: upstreamStatus, RemoteAddr: "203.0.113.7",
		})
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte("<190>Dec 16 12:00:00 npme: "), b...)
	}
	p := NewPipeline(nil, nil, metrics.New(), nil, nil, nil)
	o := &recordObserver{}
	p.SetUpstreamObserver(o)
	p.Handle(line("h1", "502", "502", "0.040"))
	p.Handle(line("h1", "404", "-", "-"))
	p.Handle(line("", "502", "502", "0.040"))
	if len(o.calls) != 1 || o.calls[0] != (upstreamCall{"h1", 1765886400123, true, 40}) {
		t.Fatalf("calls %+v", o.calls)
	}
}

type observed struct {
	hostID      string
	pid, status int
	conn        int64
}

type recordRequests struct{ calls []observed }

func (o *recordRequests) Observe(r *Request) {
	o.calls = append(o.calls, observed{r.HostID, r.PID, r.Status, r.Conn})
}

func TestHandleRequestObservers(t *testing.T) {
	line := func(hostID, extra string) []byte {
		return []byte(`<190>Dec 16 12:00:00 npme: {"msec":"1765886400.123","host_id":"` + hostID +
			`","status":"502","remote_addr":"203.0.113.7"` + extra + `}`)
	}
	d := openSQLite(t)
	m := metrics.New()
	w := NewWriter(d, m, nil)
	startWriter(t, w)
	p := NewPipeline(w, nil, m, nil, nil, nil)
	p.SetHosts(&Snapshot{Hosts: map[string]HostInfo{
		"h1":  {Name: "h1", Domains: []string{"a.example"}, Privacy: "full"},
		"off": {Name: "off", Domains: []string{"b.example"}, Privacy: "off"},
	}})
	o := &recordRequests{}
	p.SetRequestObservers(o)
	p.Handle(line("h1", `,"pid":"12","connection":"345"`))
	p.Handle(line("off", `,"pid":"12","connection":"345"`))
	p.Handle(line("h1", ""))
	p.Handle(line("h1", `,"pid":"12","connection":"-"`))

	noStore := NewPipeline(nil, nil, metrics.New(), nil, nil, nil)
	noStore.SetRequestObservers(o)
	noStore.Handle(line("h1", `,"pid":"12","connection":"345"`))

	want := []observed{
		{"h1", 12, 502, 345},
		{"off", 12, 502, 345},
		{"h1", 0, 502, 0},
		{"h1", 12, 502, 0},
		{"h1", 12, 502, 345},
	}
	if len(o.calls) != len(want) {
		t.Fatalf("calls %+v", o.calls)
	}
	for i := range want {
		if o.calls[i] != want[i] {
			t.Errorf("call %d = %+v, want %+v", i, o.calls[i], want[i])
		}
	}
}

func TestServeReadsDatagrams(t *testing.T) {
	dir, err := os.MkdirTemp("", "npme")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	addr := &net.UnixAddr{Name: filepath.Join(dir, "a.sock"), Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", addr)
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.New()
	p := NewPipeline(nil, nil, m, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Serve(ctx, conn); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	line := func(ua string) []byte {
		return []byte(`<190>Dec 16 12:00:00 npme: {"msec":"1765886400.123","status":"200","remote_addr":"203.0.113.7","ua":"` + ua + `"}`)
	}
	msg := line(strings.Repeat("u", 300-len(line(""))))
	if len(msg) != 300 {
		t.Fatalf("datagram is %d bytes", len(msg))
	}
	c, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for metricValue(t, m, "npme_ingest_lines_total") != 1 {
		if time.Now().After(deadline) {
			t.Fatal("datagram not counted within 2 s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
