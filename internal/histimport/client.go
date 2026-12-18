// Package histimport imports access log history from an accesslog-collector HTTP API into npme analytics.
package histimport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

const (
	requestTimeout = 120 * time.Second // one request
	maxResponse    = 256 << 20         // JSON body of one answer
)

// ErrUnreachable: the collector API cannot be reached or did not answer like an accesslog-collector.
var ErrUnreachable = errors.New("accesslog-collector unreachable")

// unreachableErr is an ErrUnreachable with a text that never contains a response body.
type unreachableErr struct{ msg string }

func (e *unreachableErr) Error() string { return ErrUnreachable.Error() + ": " + e.msg }
func (e *unreachableErr) Unwrap() error { return ErrUnreachable }

func unreachable(format string, a ...any) error { return &unreachableErr{fmt.Sprintf(format, a...)} }

// SourceHost is one entry of the collector's /api/hosts.
type SourceHost struct {
	Host, ServerName    string
	Requests            int64
	FirstSeen, LastSeen string // the collector's timestamp text
}

// Client reads one accesslog-collector API.
type Client struct {
	hc     *http.Client
	base   string // scheme://host:port[/prefix]
	source string // scheme://host:port
}

// NewClient accepts http(s)://host[:port][/prefix] without user info, query or fragment. hc nil: a client without
// environment proxies. Redirects are never followed.
func NewClient(rawURL string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, unreachable("the URL must look like http://host:3200")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, unreachable("the URL must not contain a user name, query or fragment")
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, unreachable("the URL has an invalid port")
	}
	source := u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
	if hc == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		hc = &http.Client{Transport: tr}
	}
	cc := *hc
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{hc: &cc, base: source + strings.TrimRight(u.EscapedPath(), "/"), source: source}, nil
}

// Source is scheme://host:port of the collector.
func (c *Client) Source() string { return c.source }

// Key identifies the collector in an_kv: the first 16 hex characters of SHA-256 over the normalized URL.
func (c *Client) Key() string {
	sum := sha256.Sum256([]byte(c.base))
	return hex.EncodeToString(sum[:])[:16]
}

// Hosts reads /api/hosts.
func (c *Client) Hosts(ctx context.Context) ([]SourceHost, error) {
	docs, err := c.get(ctx, "/api/hosts", nil)
	if err != nil {
		return nil, err
	}
	out := make([]SourceHost, 0, len(docs))
	for _, d := range docs {
		n, _ := strconv.ParseInt(d.Text("request_count"), 10, 64)
		out = append(out, SourceHost{Host: d.Text("http_host"), ServerName: d.Text("server_name"), Requests: n,
			FirstSeen: d.Text("first_seen"), LastSeen: d.Text("last_seen")})
	}
	return out, nil
}

// Logs reads /api/logs with timestamp text from >= from and <= to (string comparison in the collector), newest first,
// at most limit documents.
func (c *Client) Logs(ctx context.Context, from, to string, limit int) ([]analytics.CollectorDoc, error) {
	return c.get(ctx, "/api/logs", url.Values{"startDate": {from}, "endDate": {to}, "limit": {strconv.Itoa(limit)}})
}

// get reads the data list of a {"status":"success","data":[…]} answer.
func (c *Client) get(ctx context.Context, p string, q url.Values) ([]analytics.CollectorDoc, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	target := c.base + p
	if q != nil {
		target += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, unreachable("the URL is not usable")
	}
	req.Header.Set("User-Agent", "npme/"+version.Version)
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, unreachable("%s gave no answer within %d seconds", p, int(requestTimeout/time.Second))
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is not repeated
		}
		return nil, unreachable("%v", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil, unreachable("%s answered with a redirect: use the address of the accesslog-collector API", p)
	case resp.StatusCode != http.StatusOK:
		return nil, unreachable("%s answered with HTTP %d", p, resp.StatusCode)
	}
	var body struct {
		Status string                   `json:"status"`
		Data   []analytics.CollectorDoc `json:"data"`
	}
	lr := &io.LimitedReader{R: resp.Body, N: maxResponse + 1}
	if err := json.NewDecoder(lr).Decode(&body); err != nil {
		if ctx.Err() != nil {
			return nil, unreachable("%s: %v", p, ctx.Err())
		}
		if lr.N <= 0 {
			return nil, unreachable("%s answered with more than %d MiB", p, maxResponse>>20)
		}
		return nil, unreachable("%s did not answer with JSON", p)
	}
	if body.Status != "success" {
		return nil, unreachable("%s did not answer with status success", p)
	}
	return body.Data, nil
}
