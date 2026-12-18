package osv

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// ErrNotFound is returned by Vuln for an unknown ID.
var ErrNotFound = errors.New("vulnerability not found")

const (
	maxBatchBytes   = 32 << 20
	maxVulnBytes    = 4 << 20
	requestTimeout  = 30 * time.Second
	maxAttempts     = 3
	maxPageRounds   = 20
	maxRetryAfter   = 60 * time.Second
	maxSummary      = 300
	maxDetails      = 20000
	maxReferences   = 20
	defaultMaxBatch = 1000
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$`)

// RequestError carries only a fixed class, never a URL or a response body.
type RequestError struct {
	Class  string
	Status int
}

func (e *RequestError) Error() string { return "osv request failed: " + e.Class }

// Client talks to OSV.dev.
type Client struct {
	BaseURL, UserAgent string
	HTTP               *http.Client // nil: client without redirects, HTTP/2, env proxies
	MaxBatch           int
	sleep              func(time.Duration) // test hook
}

// NewClient returns a client for baseURL (https://api.osv.dev in production).
func NewClient(baseURL, userAgent string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), UserAgent: userAgent, MaxBatch: defaultMaxBatch}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = http.ProxyFromEnvironment
	t.ForceAttemptHTTP2 = true
	c.HTTP = &http.Client{
		Transport:     t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c.HTTP
}

func (c *Client) wait(ctx context.Context, d time.Duration) error {
	if c.sleep != nil {
		c.sleep(d)
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type wireQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

type wireResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// QueryBatch returns one Ref list per query, in input order.
func (c *Client) QueryBatch(ctx context.Context, qs []Query) ([][]Ref, error) {
	size := c.MaxBatch
	if size <= 0 {
		size = defaultMaxBatch
	}
	out := make([][]Ref, 0, len(qs))
	for start := 0; start < len(qs); start += size {
		end := min(start+size, len(qs))
		part, err := c.queryChunk(ctx, qs[start:end])
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
	}
	return out, nil
}

func (c *Client) queryChunk(ctx context.Context, qs []Query) ([][]Ref, error) {
	res := make([][]Ref, len(qs))
	tokens := make([]string, len(qs))
	pending := make([]int, len(qs))
	for i := range pending {
		pending[i] = i
	}
	for round := 0; len(pending) > 0; round++ {
		if round >= maxPageRounds {
			return nil, &RequestError{Class: "invalid response"}
		}
		req := struct {
			Queries []wireQuery `json:"queries"`
		}{Queries: make([]wireQuery, len(pending))}
		for k, i := range pending {
			w := wireQuery{Version: qs[i].Version, PageToken: tokens[i]}
			w.Package.Name, w.Package.Ecosystem = qs[i].Name, qs[i].Ecosystem
			req.Queries[k] = w
		}
		body, err := json.Marshal(req)
		if err != nil {
			return nil, &RequestError{Class: "invalid response"}
		}
		status, data, err := c.do(ctx, http.MethodPost, c.BaseURL+"/v1/querybatch", body, maxBatchBytes)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, statusError(status)
		}
		var wr wireResponse
		if json.Unmarshal(data, &wr) != nil || len(wr.Results) != len(pending) {
			return nil, &RequestError{Class: "invalid response"}
		}
		var next []int
		for k, i := range pending {
			r := wr.Results[k]
			for _, v := range r.Vulns {
				res[i] = append(res[i], Ref{ID: v.ID, Modified: v.Modified})
			}
			tokens[i] = r.NextPageToken
			if r.NextPageToken != "" {
				next = append(next, i)
			}
		}
		pending = next
	}
	return res, nil
}

type wireVuln struct {
	ID               string          `json:"id"`
	Summary          string          `json:"summary"`
	Details          string          `json:"details"`
	Aliases          []string        `json:"aliases"`
	Published        time.Time       `json:"published"`
	Modified         time.Time       `json:"modified"`
	Withdrawn        *time.Time      `json:"withdrawn"`
	Severity         []SeverityScore `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected   []Affected  `json:"affected"`
	References []Reference `json:"references"`
}

// Vuln fetches one record and trims it (only npm and Packagist entries, no version lists).
func (c *Client) Vuln(ctx context.Context, id string) (Vuln, error) {
	if !idPattern.MatchString(id) {
		return Vuln{}, errors.New("invalid vulnerability id")
	}
	status, data, err := c.do(ctx, http.MethodGet, c.BaseURL+"/v1/vulns/"+url.PathEscape(id), nil, maxVulnBytes)
	if err != nil {
		return Vuln{}, err
	}
	if status == http.StatusNotFound {
		return Vuln{}, ErrNotFound
	}
	if status != http.StatusOK {
		return Vuln{}, statusError(status)
	}
	var w wireVuln
	if json.Unmarshal(data, &w) != nil || w.ID == "" {
		return Vuln{}, &RequestError{Class: "invalid response"}
	}
	v := Vuln{
		ID: w.ID, Summary: cut(w.Summary, maxSummary), Details: cut(w.Details, maxDetails),
		Aliases: w.Aliases, Published: w.Published, Modified: w.Modified, Withdrawn: w.Withdrawn,
		Severity: w.Severity, DatabaseSeverity: w.DatabaseSpecific.Severity,
	}
	for _, a := range w.Affected {
		if a.Package.Ecosystem != "npm" && a.Package.Ecosystem != "Packagist" {
			continue
		}
		var rs []Range
		for _, r := range a.Ranges {
			if r.Type == "SEMVER" || r.Type == "ECOSYSTEM" {
				rs = append(rs, r)
			}
		}
		a.Ranges = rs
		v.Affected = append(v.Affected, a)
	}
	for _, r := range w.References {
		if len(v.References) == maxReferences {
			break
		}
		v.References = append(v.References, r)
	}
	return v, nil
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func statusError(status int) *RequestError {
	if status >= 300 && status < 400 {
		return &RequestError{Class: "redirect not followed", Status: status}
	}
	return &RequestError{Class: "HTTP " + strconv.Itoa(status), Status: status}
}

// do runs one request with up to three attempts for 429, 5xx and timeouts. It returns the
// final status and body; non-retryable statuses are returned for the caller to judge.
func (c *Client) do(ctx context.Context, method, target string, body []byte, limit int64) (int, []byte, error) {
	var last *RequestError
	for attempt := 1; ; attempt++ {
		status, data, retryAfter, err := c.once(ctx, method, target, body, limit)
		if err != nil {
			var re *RequestError
			if !errors.As(err, &re) {
				return 0, nil, err // caller's context ended
			}
			if re.Class != "timeout" {
				return 0, nil, re
			}
			last = re
		} else if status == http.StatusTooManyRequests || status >= 500 {
			last = statusError(status)
		} else {
			return status, data, nil
		}
		if attempt == maxAttempts {
			return 0, nil, last
		}
		d := 2 * time.Second
		if attempt == 2 {
			d = 8 * time.Second
		}
		if retryAfter > 0 {
			d = min(retryAfter, maxRetryAfter)
		}
		if err := c.wait(ctx, d); err != nil {
			return 0, nil, err
		}
	}
}

func (c *Client) once(ctx context.Context, method, target string, body []byte, limit int64) (int, []byte, time.Duration, error) {
	rctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(rctx, method, target, rd)
	if err != nil {
		return 0, nil, 0, &RequestError{Class: "connection failed"}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, 0, c.classify(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return 0, nil, 0, statusError(resp.StatusCode)
	}
	var retryAfter time.Duration
	if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s > 0 {
		retryAfter = time.Duration(s) * time.Second
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return 0, nil, 0, c.classify(ctx, err)
	}
	if int64(len(data)) > limit {
		return 0, nil, 0, &RequestError{Class: "invalid response"}
	}
	return resp.StatusCode, data, retryAfter, nil
}

// classify maps a transport error to a fixed class; a canceled caller context is returned as is.
func (c *Client) classify(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return &RequestError{Class: "timeout"}
	}
	var (
		cert  x509.UnknownAuthorityError
		host  x509.HostnameError
		inv   x509.CertificateInvalidError
		rec   tls.RecordHeaderError
		alert tls.AlertError
	)
	if errors.As(err, &cert) || errors.As(err, &host) || errors.As(err, &inv) || errors.As(err, &rec) || errors.As(err, &alert) {
		return &RequestError{Class: "TLS error"}
	}
	return &RequestError{Class: "connection failed"}
}
