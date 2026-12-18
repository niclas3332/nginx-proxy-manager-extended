package uptime

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Outcome is the result of one check. Error is one of the fixed classes of Ruling 13, never a target, address or
// response content.
type Outcome struct {
	OK, Unknown  bool
	MS           int       // -1 = none
	StatusCode   int       // http only
	Error        string    // a fixed class; "" when OK
	CertNotAfter time.Time // https and cert checks
}

// Prober runs the checks. Use it as a pointer; it must not be copied after the first check.
type Prober struct {
	Version  string        // User-Agent npme-uptime/<version>
	Resolver *net.Resolver // nil = net.DefaultResolver
	Now      func() time.Time
	Passive  *Tracker      // nil = passive checks are unknown
	Traffic  TrafficSource // nil = traffic checks are unknown (analytics storage off)

	once       sync.Once
	transports [2]*http.Transport // [0] verifies TLS, [1] does not
}

var errTooManyRedirects = errors.New("too many redirects")

// TrafficSource returns the requests of a host in the last 60 minutes and its baseline (the average of the same
// 60 minutes on the previous 7 days) from the analytics data. ErrNoAnalytics when analytics storage is off.
type TrafficSource func(ctx context.Context, hostID string, at time.Time) (current int64, baseline float64, err error)

// ErrNoAnalytics is returned by a TrafficSource while analytics storage is off.
var ErrNoAnalytics = errors.New("analytics storage is off")

func (p *Prober) checkTraffic(ctx context.Context, m Monitor) Outcome {
	if p.Traffic == nil {
		return Outcome{Unknown: true, MS: -1, Error: "analytics storage is off"}
	}
	cur, base, err := p.Traffic(ctx, m.HostID, p.now())
	switch {
	case errors.Is(err, ErrNoAnalytics):
		return Outcome{Unknown: true, MS: -1, Error: "analytics storage is off"}
	case err != nil:
		return Outcome{Unknown: true, MS: -1, Error: "analytics query failed"}
	}
	return trafficOutcome(*m.Traffic, cur, base)
}

// trafficOutcome fails when the baseline has at least min_baseline requests per hour and the last hour has less
// than min_percent of it; a smaller baseline is not judged (a success).
func trafficOutcome(c TrafficConfig, current int64, baseline float64) Outcome {
	if baseline < float64(c.MinBaseline) || float64(current)*100 >= float64(c.MinPercent)*baseline {
		return Outcome{OK: true, MS: -1}
	}
	return Outcome{MS: -1, Error: fmt.Sprintf("traffic low: %d requests in the last hour, usually %d", current, int64(math.Round(baseline)))}
}

func failed(class string) Outcome { return Outcome{MS: -1, Error: class} }

// failedConn is failed(classify(err)) plus the expiry of the server certificate when its verification failed.
func failedConn(err error) Outcome {
	out := failed(classify(err))
	var ve *tls.CertificateVerificationError
	if errors.As(err, &ve) && len(ve.UnverifiedCertificates) > 0 {
		out.CertNotAfter = ve.UnverifiedCertificates[0].NotAfter
	}
	return out
}

func sinceMS(start time.Time) int { return int(time.Since(start) / time.Millisecond) }

func (p *Prober) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Check runs one check of m; ctx carries the monitor timeout.
func (p *Prober) Check(ctx context.Context, m Monitor) Outcome {
	switch {
	case m.Type == TypeHTTP && m.HTTP != nil:
		return p.checkHTTP(ctx, m.HTTP)
	case m.Type == TypeTCP && m.TCP != nil:
		return p.checkTCP(ctx, m.TCP)
	case m.Type == TypePing && m.Ping != nil:
		return ping(ctx, p.Resolver, m.Ping.Host)
	case m.Type == TypeCert && m.Cert != nil:
		return p.checkCert(ctx, m.Cert)
	case m.Type == TypePassive && m.Passive != nil && p.Passive != nil:
		return passiveOutcome(*m.Passive, p.Passive.Window(m.HostID, m.Passive.WindowMinutes))
	case m.Type == TypeTraffic && m.Traffic != nil:
		return p.checkTraffic(ctx, m)
	}
	return Outcome{Unknown: true, MS: -1}
}

func (p *Prober) dialer() *net.Dialer { return &net.Dialer{Resolver: p.Resolver} }

func (p *Prober) transport(verify bool) *http.Transport {
	p.once.Do(func() {
		for i, skip := range []bool{false, true} {
			p.transports[i] = &http.Transport{
				Proxy:                  nil,
				DialContext:            p.dialer().DialContext,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: skip}, //nolint:gosec // verify_tls off is the owner's choice
				DisableKeepAlives:      true,
				MaxResponseHeaderBytes: 64 << 10,
			}
		}
	})
	if verify {
		return p.transports[0]
	}
	return p.transports[1]
}

func (p *Prober) checkHTTP(ctx context.Context, c *HTTPConfig) Outcome {
	client := &http.Client{
		Transport: p.transport(c.VerifyTLS),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !c.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) > maxRedirects {
				return errTooManyRedirects
			}
			if origin(req.URL.String()) != origin(via[0].URL.String()) {
				// the secrets of the monitor only go to the server of its URL
				for _, h := range c.Headers {
					if h.Secret {
						req.Header.Del(h.Name)
					}
				}
				if c.BasicAuthUser != "" {
					req.Header.Del("Authorization")
				}
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, c.Method, c.URL, nil)
	if err != nil {
		return failed("connection failed")
	}
	if c.HostHeader != "" {
		req.Host = c.HostHeader
	}
	req.Header.Set("User-Agent", "npme-uptime/"+p.Version)
	for _, h := range c.Headers {
		req.Header.Set(h.Name, h.Value)
	}
	if c.BasicAuthUser != "" {
		req.SetBasicAuth(c.BasicAuthUser, c.BasicAuthPassword)
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return failedConn(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out := Outcome{MS: sinceMS(start), StatusCode: resp.StatusCode}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		out.CertNotAfter = resp.TLS.PeerCertificates[0].NotAfter
	}

	if !statusExpected(c.ExpectedStatus, resp.StatusCode) {
		out.Error = "HTTP " + strconv.Itoa(resp.StatusCode)
		return out
	}
	if c.Keyword != "" && c.Method != http.MethodHead {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyRead))
		found := bytes.Contains(body, []byte(c.Keyword))
		if err != nil && !found { // a keyword read before the error counts as found
			out.Error = classify(err)
			return out
		}
		switch {
		case c.KeywordMode == "absent" && found:
			out.Error = "keyword found"
			return out
		case c.KeywordMode != "absent" && !found:
			out.Error = "keyword not found"
			return out
		}
	}
	if c.MaxResponseMS > 0 && out.MS > c.MaxResponseMS {
		out.Error = fmt.Sprintf("slow: %d ms", out.MS)
		return out
	}
	out.OK = true
	return out
}

func statusExpected(expected string, code int) bool {
	ranges, err := ParseExpectedStatus(expected)
	if err != nil {
		return false
	}
	for _, r := range ranges {
		if code >= r[0] && code <= r[1] {
			return true
		}
	}
	return false
}

func (p *Prober) checkTCP(ctx context.Context, c *TCPConfig) Outcome {
	start := time.Now()
	conn, err := p.dialer().DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
	if err != nil {
		return failed(classify(err))
	}
	out := Outcome{OK: true, MS: sinceMS(start)}
	_ = conn.Close()
	return out
}

func (p *Prober) checkCert(ctx context.Context, c *CertConfig) Outcome {
	d := &tls.Dialer{
		NetDialer: p.dialer(),
		Config:    &tls.Config{MinVersion: tls.VersionTLS12, ServerName: c.ServerName, InsecureSkipVerify: !c.Verify}, //nolint:gosec // verify off is the owner's choice
	}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
	if err != nil {
		return failedConn(err)
	}
	defer func() { _ = conn.Close() }()
	out := Outcome{MS: sinceMS(start)}
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		out.Error = "TLS error"
		return out
	}
	out.CertNotAfter = certs[0].NotAfter
	left := out.CertNotAfter.Sub(p.now())
	if left <= 0 {
		out.Error = "certificate expired"
		return out
	}
	if n := int(left / (24 * time.Hour)); n < c.Days {
		out.Error = fmt.Sprintf("certificate expires in %d days", n)
		return out
	}
	out.OK = true
	return out
}

// classify maps an error to a fixed class of Ruling 13.
func classify(err error) string {
	var (
		dnsErr      *net.DNSError
		hostErr     x509.HostnameError
		unknownAuth x509.UnknownAuthorityError
		invalid     x509.CertificateInvalidError
		verifyErr   *tls.CertificateVerificationError
		recordErr   tls.RecordHeaderError
		alertErr    tls.AlertError
		netErr      net.Error
	)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errTooManyRedirects):
		return "too many redirects"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &dnsErr):
		return "DNS lookup failed"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.As(err, &hostErr):
		return "certificate name mismatch"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "certificate expired"
	case errors.As(err, &unknownAuth), errors.As(err, &invalid), errors.As(err, &verifyErr):
		return "certificate not trusted"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &recordErr), errors.As(err, &alertErr), isTLSText(err):
		return "TLS error"
	}
	return "connection failed"
}

// isTLSText reports whether the innermost error is one of the plain "tls: …" errors of crypto/tls.
func isTLSText(err error) bool {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return strings.Contains(err.Error(), "tls: ")
		}
		err = next
	}
}
