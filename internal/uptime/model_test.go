package uptime

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

func httpMonitor(mod func(*Monitor)) Monitor {
	m := DefaultMonitor(TypeHTTP)
	m.Name = "site"
	m.HTTP.URL = "https://example.test/health"
	if mod != nil {
		mod(&m)
	}
	return m
}

func TestValidateMonitor(t *testing.T) {
	tests := []struct {
		name  string
		m     Monitor
		field string // "" = valid
		text  string
	}{
		{"valid http", httpMonitor(nil), "", ""},
		{"no url", httpMonitor(func(m *Monitor) { m.HTTP.URL = "" }), "http.url", ""},
		{"credentials", httpMonitor(func(m *Monitor) { m.HTTP.URL = "https://user:pw@example.test/" }), "http.url", "credentials are not allowed"},
		{"ftp", httpMonitor(func(m *Monitor) { m.HTTP.URL = "ftp://example.test/" }), "http.url", ""},
		{"method POST", httpMonitor(func(m *Monitor) { m.HTTP.Method = "POST" }), "http.method", ""},
		{"expected ok", httpMonitor(func(m *Monitor) { m.HTTP.ExpectedStatus = "200-399,418" }), "", ""},
		{"expected 99", httpMonitor(func(m *Monitor) { m.HTTP.ExpectedStatus = "99" }), "http.expected_status", ""},
		{"expected open range", httpMonitor(func(m *Monitor) { m.HTTP.ExpectedStatus = "200-" }), "http.expected_status", ""},
		{"expected 11 parts", httpMonitor(func(m *Monitor) { m.HTTP.ExpectedStatus = strings.Repeat("200,", 10) + "201" }), "http.expected_status", ""},
		{"keyword 201 bytes", httpMonitor(func(m *Monitor) { m.HTTP.Keyword = strings.Repeat("a", 201) }), "http.keyword", ""},
		{"keyword NUL", httpMonitor(func(m *Monitor) { m.HTTP.Keyword = "a\x00b" }), "http.keyword", ""},
		{"HEAD with keyword", httpMonitor(func(m *Monitor) { m.HTTP.Method, m.HTTP.Keyword = "HEAD", "ok" }), "http.keyword", ""},
		{"bad host header", httpMonitor(func(m *Monitor) { m.HTTP.HostHeader = "a b" }), "http.host_header", ""},
		{"interval 10s", httpMonitor(func(m *Monitor) { m.Interval = 10 * time.Second }), "interval", ""},
		{"timeout >= interval", httpMonitor(func(m *Monitor) { m.Interval, m.Timeout = 30*time.Second, 30*time.Second }), "timeout", ""},
		{"name NUL", httpMonitor(func(m *Monitor) { m.Name = "a\x00b" }), "name", ""},
		{"name control", httpMonitor(func(m *Monitor) { m.Name = "a\nb" }), "name", ""},
		{"passive without host", func() Monitor {
			m := DefaultMonitor(TypePassive)
			m.Name = "traffic"
			return m
		}(), "host_id", ""},
		{"tcp with http block", func() Monitor {
			m := DefaultMonitor(TypeTCP)
			m.Name, m.TCP.Host, m.TCP.Port = "db", "192.0.2.10", 5432
			m.HTTP = &HTTPConfig{URL: "https://example.test/"}
			return m
		}(), "http", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.m.Normalize()
			if tc.field == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			var ve *hosts.ValidationError
			if !errors.As(err, &ve) || ve.Field != tc.field || !strings.Contains(ve.Reason, tc.text) {
				t.Fatalf("want field %q containing %q, got %v", tc.field, tc.text, err)
			}
		})
	}
}

func TestMonitorDefaults(t *testing.T) {
	m := httpMonitor(nil)
	if err := m.Normalize(); err != nil {
		t.Fatal(err)
	}
	h := m.HTTP
	if h.Method != "GET" || h.ExpectedStatus != "200-399" || !h.FollowRedirects || !h.VerifyTLS ||
		m.Interval != 60*time.Second || m.Timeout != 10*time.Second || m.FailureThreshold != 3 || m.Severity != events.Warning {
		t.Fatalf("http defaults: %+v %+v", m, h)
	}

	c := DefaultMonitor(TypeCert)
	c.Name, c.Cert.Host = "cert", "Example.Test"
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	if c.Cert.Port != 443 || c.Cert.Days != 14 || c.Cert.ServerName != "example.test" || !c.Cert.Verify ||
		c.Interval != 6*time.Hour || c.Timeout != 15*time.Second {
		t.Fatalf("cert defaults: %+v %+v", c, c.Cert)
	}

	p := DefaultMonitor(TypePassive)
	p.Name, p.HostID = "traffic", "h1"
	if err := p.Normalize(); err != nil {
		t.Fatal(err)
	}
	if p.FailureThreshold != 2 || p.Interval != 60*time.Second || p.Passive.ErrorRatePercent != 50 || p.Passive.MinRequests != 10 || p.Passive.WindowMinutes != 5 {
		t.Fatalf("passive defaults: %+v %+v", p, p.Passive)
	}
}

func TestStatusPageNormalize(t *testing.T) {
	ok := func() StatusPage {
		return StatusPage{Name: "public", Title: "Status", Monitors: []StatusPageMonitor{{MonitorID: "m1", Label: "Web"}}}
	}
	p := ok()
	if err := p.Normalize(); err != nil || p.HistoryDays != 90 {
		t.Fatalf("valid page: %v %+v", err, p)
	}
	for name, mod := range map[string]func(*StatusPage){
		"no monitors": func(p *StatusPage) { p.Monitors = nil },
		"duplicate":   func(p *StatusPage) { p.Monitors = append(p.Monitors, p.Monitors[0]) },
		"history":     func(p *StatusPage) { p.HistoryDays = 45 },
		"title NUL":   func(p *StatusPage) { p.Title = "a\x00" },
		"label empty": func(p *StatusPage) { p.Monitors[0].Label = " " },
	} {
		p := ok()
		mod(&p)
		if err := p.Normalize(); !errors.Is(err, hosts.ErrInvalid) {
			t.Fatalf("%s: want invalid, got %v", name, err)
		}
	}
}
