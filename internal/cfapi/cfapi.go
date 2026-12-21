// Package cfapi is a small client of the Cloudflare API v4 built from the stored values of a DNS credential with
// provider cloudflare (the lego environment names: CF_DNS_API_TOKEN, CF_ZONE_API_TOKEN, CF_API_KEY + CF_API_EMAIL and
// their CLOUDFLARE_* aliases). The values never leave the server: errors are fixed texts without the token, the URL
// or the answer body. Every call has a 10 s timeout, follows no redirects and uses no environment proxy. A credential's
// CLOUDFLARE_BASE_URL is never used: the token only goes to Cloudflare.
package cfapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// BaseURL is the Cloudflare API.
const BaseURL = "https://api.cloudflare.com/client/v4"

// Timeout bounds every call.
const Timeout = 10 * time.Second

// bodyCap is the largest answer read.
const bodyCap = 4 << 20

// Errors of the client. Every error a call returns is one of them or "the Cloudflare API answered HTTP <status>".
var (
	ErrNoLogin     = errors.New("the credential has no Cloudflare API token or API key")
	ErrRefused     = errors.New("Cloudflare refused the credential")
	ErrUnreachable = errors.New("the Cloudflare API did not answer")
	ErrAnswer      = errors.New("the Cloudflare API sent an answer npme cannot read")
	ErrNotFound    = errors.New("Cloudflare does not know this zone or record, or the credential cannot see it")
	// ErrTooManyZones / ErrTooManyRecords: the list is longer than npme reads (a cut list would hide records).
	ErrTooManyZones   = errors.New("the credential can see more than 1000 zones; npme reads at most 1000")
	ErrTooManyRecords = errors.New("the zone has more than 2000 records ; npme reads at most 2000")
)

// Client calls the Cloudflare API with one credential.
type Client struct {
	values  map[string]string
	base    string
	httpc   *http.Client
	timeout time.Duration
}

// Option changes a Client (tests).
type Option func(*Client)

// WithBaseURL replaces BaseURL (tests only).
func WithBaseURL(u string) Option { return func(c *Client) { c.base = strings.TrimSuffix(u, "/") } }

// WithHTTPClient replaces the HTTP client (tests only). Its redirect policy is kept as it is.
func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.httpc = h } }

var defaultHTTP = &http.Client{
	Transport: &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		ForceAttemptHTTP2:   true,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// New returns a client for the stored values of a Cloudflare DNS credential. ErrNoLogin when they hold neither a
// token nor an API key with its e-mail.
func New(values map[string]string, opts ...Option) (*Client, error) {
	c := &Client{values: values, base: BaseURL, httpc: defaultHTTP, timeout: Timeout}
	for _, o := range opts {
		o(c)
	}
	if !c.auth(http.Header{}, false) {
		return nil, ErrNoLogin
	}
	return c, nil
}

func (c *Client) value(names ...string) string {
	for _, n := range names {
		if s := strings.TrimSpace(c.values[n]); s != "" {
			return s
		}
	}
	return ""
}

// auth sets the credential headers. zone: a zone call (prefers the Zone:Read token), else a DNS records call
// (prefers the DNS:Edit token). A token wins over the global API key.
func (c *Client) auth(h http.Header, zone bool) bool {
	dnsTok := c.value("CF_DNS_API_TOKEN", "CLOUDFLARE_DNS_API_TOKEN")
	zoneTok := c.value("CF_ZONE_API_TOKEN", "CLOUDFLARE_ZONE_API_TOKEN")
	tok := dnsTok
	if (zone && zoneTok != "") || tok == "" {
		tok = zoneTok
	}
	if tok != "" {
		h.Set("Authorization", "Bearer "+tok)
		return true
	}
	key, email := c.value("CF_API_KEY", "CLOUDFLARE_API_KEY"), c.value("CF_API_EMAIL", "CLOUDFLARE_EMAIL")
	if key != "" && email != "" {
		h.Set("X-Auth-Key", key)
		h.Set("X-Auth-Email", email)
		return true
	}
	return false
}

// Answer is the envelope of a Cloudflare answer (result_info for paging).
type Answer struct {
	Success    bool            `json:"success"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *struct {
		Page       int `json:"page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

// Do sends one call: method, path below the base URL (already escaped), query and an optional JSON body; the result
// field of the answer is decoded into out (nil = ignored). zone picks the zone token (see auth). Exported so callers
// in this package's family (record writes) share the error handling; it never returns the body or the URL.
func (c *Client) Do(ctx context.Context, method, path string, q url.Values, body any, zone bool, out any) (*Answer, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, ErrAnswer
		}
		rd = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, ErrAnswer
	}
	if !c.auth(req.Header, zone) {
		return nil, ErrNoLogin
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpc.Do(req)
	if err != nil {
		return nil, ErrUnreachable
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, bodyCap))
	if err != nil {
		return nil, ErrUnreachable
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, ErrRefused
	case resp.StatusCode == http.StatusNotFound:
		return nil, ErrNotFound
	case resp.StatusCode/100 != 2:
		return nil, c.apiError(resp.StatusCode, raw)
	}
	var env Answer
	if json.Unmarshal(raw, &env) != nil || !env.Success {
		return nil, ErrAnswer
	}
	if out != nil && json.Unmarshal(env.Result, out) != nil {
		return nil, ErrAnswer
	}
	return &env, nil
}

// Zone is a Cloudflare zone.
type Zone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// validID reports whether a Cloudflare ID can go into a path.
func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// ListZones returns the zones the credential can read (at most 20 pages of 50).
func (c *Client) ListZones(ctx context.Context) ([]Zone, error) {
	var all []Zone
	for page := 1; page <= 20; page++ {
		var list []Zone
		env, err := c.Do(ctx, http.MethodGet, "/zones", url.Values{"per_page": {"50"}, "page": {fmt.Sprint(page)}}, nil, true, &list)
		if err != nil {
			return nil, err
		}
		for _, z := range list {
			if validID(z.ID) {
				all = append(all, z)
			}
		}
		if env.ResultInfo == nil || page >= env.ResultInfo.TotalPages {
			break
		}
		if page == 20 {
			return nil, ErrTooManyZones
		}
	}
	return all, nil
}

// ZoneByName returns the zone with exactly this name; ErrNotFound when the credential cannot see it.
func (c *Client) ZoneByName(ctx context.Context, name string) (Zone, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	var list []Zone
	if _, err := c.Do(ctx, http.MethodGet, "/zones", url.Values{"name": {name}}, nil, true, &list); err != nil {
		return Zone{}, err
	}
	for _, z := range list {
		if strings.EqualFold(z.Name, name) && validID(z.ID) {
			return z, nil
		}
	}
	return Zone{}, ErrNotFound
}

// Record is a DNS record of a zone.
type Record struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl"`
	// Proxiable: Cloudflare can proxy this record (A, AAAA and CNAME with a public target).
	Proxiable bool `json:"proxiable"`
	// Comment is the record's note; npme marks the records it created there (see internal/dnsmgmt).
	Comment string   `json:"comment"`
	Tags    []string `json:"tags"`
	// Settings are the record settings (ipv4_only, ipv6_only, flatten_cname, …), kept as Cloudflare sent them.
	Settings   json.RawMessage `json:"settings,omitempty"`
	ModifiedOn time.Time       `json:"modified_on"`
}

// ListRecords returns the records of the zone with exactly this name ("" = every record; at most 20 pages of 100).
func (c *Client) ListRecords(ctx context.Context, zoneID, name string) ([]Record, error) {
	if !validID(zoneID) {
		return nil, ErrNotFound
	}
	var all []Record
	for page := 1; page <= 20; page++ {
		q := url.Values{"per_page": {"100"}, "page": {fmt.Sprint(page)}}
		if name != "" {
			q.Set("name", strings.ToLower(strings.TrimSuffix(name, ".")))
		}
		var list []Record
		env, err := c.Do(ctx, http.MethodGet, "/zones/"+zoneID+"/dns_records", q, nil, false, &list)
		if err != nil {
			return nil, err
		}
		for _, r := range list {
			if name == "" || strings.EqualFold(strings.TrimSuffix(r.Name, "."), strings.TrimSuffix(name, ".")) {
				all = append(all, r)
			}
		}
		if env.ResultInfo == nil || page >= env.ResultInfo.TotalPages {
			break
		}
		if page == 20 {
			return nil, ErrTooManyRecords
		}
	}
	return all, nil
}
