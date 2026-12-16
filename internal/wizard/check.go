// Package wizard has the checks of the setup wizard: does a domain reach this npme (HTTP self-probe through the
// ACME webroot), and does nginx serve a trusted certificate for it (HTTPS to loopback with SNI).
package wizard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

const (
	checkTimeout = 10 * time.Second
	maxProbeBody = 1024
	challengeDir = ".well-known/acme-challenge"
)

// Domain check results.
const (
	ResultOK           = "ok"
	ResultDNSNotFound  = "dns_not_found"
	ResultNotReachable = "not_reachable"
	ResultOtherServer  = "other_server"
	ResultNginxOff     = "nginx_off"
)

// Checker runs the wizard checks. The zero value answers nginx_off for every domain check.
type Checker struct {
	ACMERoot  string // <data>/acme
	HTTPSAddr string // "127.0.0.1:<NPME_HTTPS_PORT>"
	Nginx     bool   // false → CheckDomain answers "nginx_off"
	// Lookup resolves a domain; nil: net.DefaultResolver.LookupNetIP(ctx, "ip", host).
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// Transport is used for the HTTP probe; nil: a transport that dials only the addresses Lookup returned.
	Transport http.RoundTripper
	RootCAs   *x509.CertPool // nil: system roots
}

// DomainResult is the answer of CheckDomain.
type DomainResult struct {
	Domain    string
	Addresses []string
	Result    string // ok | dns_not_found | not_reachable | other_server | nginx_off
	Detail    string // plain text for the UI (error text, status code)
}

// HTTPSResult is the answer of CheckHTTPS.
type HTTPSResult struct {
	OK       bool
	Detail   string
	NotAfter time.Time // of the served certificate when TLS succeeded
}

// CheckDomain resolves domain and fetches a random probe file through http://<domain>/.well-known/acme-challenge/.
// Only when this npme serves the file back is the result ok. Redirects are not followed, at most 1 KiB of the
// answer is read, and the probe file is removed in every case. The error is only for local failures (the probe
// file cannot be written); everything the network does is a result.
func (c *Checker) CheckDomain(ctx context.Context, domain string) (DomainResult, error) {
	res := DomainResult{Domain: domain, Addresses: []string{}}
	if !c.Nginx {
		res.Result = ResultNginxOff
		res.Detail = "nginx does not run (NPME_NGINX=off), so nothing answers on the HTTP port."
		return res, nil
	}
	lookup := c.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	// One deadline for the lookup and the HTTP request together.
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	addrs, err := lookup(ctx, domain)
	addrs = uniqueAddrs(addrs)
	if err != nil || len(addrs) == 0 {
		res.Result = ResultDNSNotFound
		res.Detail = "The domain has no A or AAAA record."
		if err != nil {
			res.Detail = err.Error()
		}
		return res, nil
	}
	for _, a := range addrs {
		res.Addresses = append(res.Addresses, a.String())
	}

	name, content, err := c.writeProbe()
	if err != nil {
		return DomainResult{}, err
	}
	defer func() { _ = os.Remove(filepath.Join(c.ACMERoot, challengeDir, name)) }()

	rt := c.Transport
	if rt == nil {
		rt = pinnedTransport(addrs)
	}
	client := &http.Client{
		Transport:     rt,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	u := &url.URL{Scheme: "http", Host: domain, Path: "/" + challengeDir + "/" + name}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return DomainResult{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		res.Result = ResultNotReachable
		res.Detail = err.Error()
		return res, nil
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	if err == nil && resp.StatusCode == http.StatusOK && bytes.Equal(body, content) {
		res.Result = ResultOK
		res.Detail = "npme answered through " + domain + "."
		return res, nil
	}
	res.Result = ResultOtherServer
	switch {
	case resp.StatusCode != http.StatusOK:
		res.Detail = fmt.Sprintf("HTTP %d: another server answered instead of npme.", resp.StatusCode)
	case err != nil:
		res.Detail = "HTTP 200, but reading the answer failed: " + err.Error()
	default:
		res.Detail = "HTTP 200, but the answer is not npme's probe file: another server answered."
	}
	return res, nil
}

// writeProbe writes a random file into the ACME challenge directory and returns its name and content. The name
// matches the challenge pattern of the nginx config ([A-Za-z0-9_-]+).
func (c *Checker) writeProbe() (string, []byte, error) {
	raw := make([]byte, 16)
	secret := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	if _, err := rand.Read(secret); err != nil {
		return "", nil, err
	}
	name := "npme-probe-" + base64.RawURLEncoding.EncodeToString(raw)
	content := []byte(hex.EncodeToString(secret))
	dir := filepath.Join(c.ACMERoot, challengeDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", nil, fmt.Errorf("create %s: %w", dir, err)
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return "", nil, fmt.Errorf("write probe file: %w", err)
	}
	_, werr := f.Write(content)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(f.Name())
		return "", nil, fmt.Errorf("write probe file: %w", werr)
	}
	return name, content, nil
}

// pinnedTransport dials only addrs (the addresses the check resolved and shows), never a second DNS answer, and
// uses no proxy from the environment. Like the stdlib's serial dial, each address gets an equal share of the time
// left, so one unreachable address does not use up the whole deadline.
func pinnedTransport(addrs []netip.Addr) *http.Transport {
	return &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var d net.Dialer
			var errs []error
			for i, a := range addrs {
				actx, cancel := ctx, context.CancelFunc(func() {})
				if deadline, ok := ctx.Deadline(); ok {
					actx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(addrs)-i))
				}
				conn, err := d.DialContext(actx, "tcp", net.JoinHostPort(a.String(), port))
				cancel()
				if err == nil {
					return conn, nil
				}
				errs = append(errs, err)
				if ctx.Err() != nil {
					break
				}
			}
			return nil, errors.Join(errs...)
		},
	}
}

func uniqueAddrs(in []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(in))
	seen := map[netip.Addr]bool{}
	for _, a := range in {
		a = a.Unmap()
		if !a.IsValid() || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

// RemoveLeftoverProbes deletes probe files that a crash left in the ACME webroot (best effort, logged at debug).
func (c *Checker) RemoveLeftoverProbes(log *slog.Logger) {
	if c.ACMERoot == "" {
		return
	}
	files, err := filepath.Glob(filepath.Join(c.ACMERoot, challengeDir, "npme-probe-*"))
	if err != nil {
		log.Debug("setup wizard: list leftover probe files", "error", err)
		return
	}
	for _, f := range files {
		if err := os.Remove(f); err != nil {
			log.Debug("setup wizard: remove leftover probe file", "file", f, "error", err)
		} else {
			log.Debug("setup wizard: removed leftover probe file", "file", f)
		}
	}
}

// CheckHTTPS connects to nginx's HTTPS port on loopback with SNI = domain, verifies the certificate against the
// system roots (or RootCAs) and the domain, and fetches /healthz through the admin host. Any HTTP status below
// 500 is OK; 503 means the admin host has no certificate yet.
func (c *Checker) CheckHTTPS(ctx context.Context, domain string) (HTTPSResult, error) {
	if !c.Nginx {
		return HTTPSResult{Detail: "nginx does not run (NPME_NGINX=off)"}, nil
	}
	cfg := &tls.Config{ServerName: domain, RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12}
	dialer := &tls.Dialer{Config: cfg}
	client := &http.Client{
		Timeout: checkTimeout,
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", c.HTTPSAddr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	u := &url.URL{Scheme: "https", Host: domain, Path: "/healthz"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return HTTPSResult{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return HTTPSResult{Detail: err.Error()}, nil
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeBody))
	var res HTTPSResult
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		res.NotAfter = resp.TLS.PeerCertificates[0].NotAfter
	}
	switch {
	case resp.StatusCode == http.StatusServiceUnavailable:
		res.Detail = "The admin host answers 503: the certificate is not issued yet."
	case resp.StatusCode >= 500:
		res.Detail = fmt.Sprintf("The admin host answers HTTP %d.", resp.StatusCode)
	default:
		res.OK = true
		res.Detail = "nginx serves a trusted certificate for " + domain + "."
	}
	return res, nil
}
