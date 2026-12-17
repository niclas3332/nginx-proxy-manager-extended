package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultGitHubBaseURL is the GitHub REST API.
	DefaultGitHubBaseURL = "https://api.github.com"
	ghAPIVersion         = "2022-11-28"
	ghLatestTimeout      = 15 * time.Second
	ghDownloadTimeout    = 10 * time.Minute
	ghMaxJSON            = 1 << 20
	ghMaxRedirects       = 3
	// ghUnauthBudget is the number of requests without a token per rolling hour for the whole instance. GitHub
	// allows 60 per IP; the rest is left for the npme update check and browsers on the same address (Ruling 15).
	ghUnauthBudget = 40
	// ghSecondaryWait is the wait after a 429 without rate-limit headers.
	ghSecondaryWait = time.Minute
)

// ghRelease is the part of a GitHub release npme reads.
type ghRelease struct {
	TagName string    `json:"tag_name"`
	Name    string    `json:"name"`
	Assets  []ghAsset `json:"assets"`
}

type ghAsset struct {
	ID     int64   `json:"id"`
	Name   string  `json:"name"`
	State  string  `json:"state"`
	Size   int64   `json:"size"`
	Digest *string `json:"digest"`
}

// rateLimitError means GitHub (or the instance budget) allows no request before until.
type rateLimitError struct{ until time.Time }

func (e *rateLimitError) Error() string {
	return "GitHub rate limit reached, next request after " + e.until.UTC().Format(time.RFC3339)
}

// ghError is a failed GitHub request. Its text is fixed or built from status codes only: no URL, no token.
type ghError struct{ msg string }

func (e *ghError) Error() string { return e.msg }

// budget allows max events per rolling window.
type budget struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	now    func() time.Time
	times  []time.Time
}

// take records one request; without room it returns false and the time a request is allowed again.
func (b *budget) take() (bool, time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	i := 0
	for i < len(b.times) && now.Sub(b.times[i]) >= b.window {
		i++
	}
	b.times = b.times[i:]
	if len(b.times) >= b.max {
		return false, b.times[0].Add(b.window)
	}
	b.times = append(b.times, now)
	return true, time.Time{}
}

// githubClient reads releases and downloads release assets. It never uses proxies from the environment (unless
// the given client does), follows at most 3 redirects, only to https, and sends the token only to the API host.
type githubClient struct {
	base   string
	hc     *http.Client
	ua     string
	unauth *budget
	now    func() time.Time
}

func newGitHubClient(base string, hc *http.Client, version string, now func() time.Time) *githubClient {
	if base == "" {
		base = DefaultGitHubBaseURL
	}
	var c http.Client
	if hc != nil {
		c = *hc
	} else {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		c.Transport = tr
	}
	c.CheckRedirect = checkRedirect
	if version == "" {
		version = "dev"
	}
	return &githubClient{
		base: strings.TrimRight(base, "/"), hc: &c, ua: "npme/" + version, now: now,
		unauth: &budget{max: ghUnauthBudget, window: time.Hour, now: now},
	}
}

// checkRedirect follows at most 3 redirects, only to https, and drops the token when the host changes (Go
// itself keeps it for subdomains).
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > ghMaxRedirects {
		return &ghError{"GitHub redirected too often"}
	}
	if req.URL.Scheme != "https" {
		return &ghError{"GitHub redirected to an address without https"}
	}
	if req.URL.Host != via[0].URL.Host {
		req.Header.Del("Authorization")
	}
	return nil
}

// request sends one GET. An empty token counts against the instance budget for unauthenticated requests.
func (c *githubClient) request(ctx context.Context, url, accept, token, etag string) (*http.Response, error) {
	if token == "" {
		if ok, until := c.unauth.take(); !ok {
			return nil, &rateLimitError{until: until}
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, &ghError{"invalid GitHub address"}
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", ghAPIVersion)
	req.Header.Set("User-Agent", c.ua)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, &ghError{"GitHub did not answer in time"}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err() // shutdown: the caller stores nothing
		}
		var ge *ghError
		if errors.As(err, &ge) {
			return nil, ge // redirect refused; *url.Error would carry the URL
		}
		return nil, &ghError{"GitHub is not reachable"}
	}
	return resp, nil
}

// statusErr maps a non-success answer. 403/429 with x-ratelimit-remaining 0 or retry-after are rate limits.
func (c *githubClient) statusErr(resp *http.Response) error {
	now := c.now()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s >= 0 {
			return &rateLimitError{until: now.Add(time.Duration(min(s, 86400)) * time.Second)} // at most a day
		}
		if resp.Header.Get("X-Ratelimit-Remaining") == "0" {
			until := now.Add(ghSecondaryWait)
			if s, err := strconv.ParseInt(resp.Header.Get("X-Ratelimit-Reset"), 10, 64); err == nil && time.Unix(s, 0).After(now) {
				until = time.Unix(s, 0)
			}
			return &rateLimitError{until: until}
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			return &rateLimitError{until: now.Add(ghSecondaryWait)}
		}
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return &ghError{"the token was rejected"}
	case http.StatusNotFound:
		return &ghError{"repository or release not found (a private repository needs a token)"}
	}
	return &ghError{fmt.Sprintf("GitHub answered HTTP %d", resp.StatusCode)}
}

// latest returns the newest published release of repo. With a matching etag GitHub answers 304: notModified.
func (c *githubClient) latest(ctx context.Context, repo, etag, token string) (rel ghRelease, newETag string, notModified bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, ghLatestTimeout)
	defer cancel()
	resp, err := c.request(ctx, c.base+"/repos/"+repo+"/releases/latest", "application/vnd.github+json", token, etag)
	if err != nil {
		return ghRelease{}, "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return ghRelease{}, etag, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return ghRelease{}, "", false, c.statusErr(resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, ghMaxJSON+1))
	if err != nil {
		if ctx.Err() != nil {
			return ghRelease{}, "", false, &ghError{"GitHub did not answer in time"}
		}
		return ghRelease{}, "", false, &ghError{"reading the GitHub answer failed"}
	}
	if len(body) > ghMaxJSON {
		return ghRelease{}, "", false, &ghError{"the GitHub answer is larger than 1 MiB"}
	}
	if err := json.Unmarshal(body, &rel); err != nil || rel.TagName == "" {
		return ghRelease{}, "", false, &ghError{"the GitHub answer is not a release"}
	}
	return rel, resp.Header.Get("ETag"), false, nil
}

// download writes the asset to w (at most MaxUploadBytes). GitHub answers 200 or redirects to its storage host.
func (c *githubClient) download(ctx context.Context, repo string, assetID int64, token string, w io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, ghDownloadTimeout)
	defer cancel()
	resp, err := c.request(ctx, c.base+"/repos/"+repo+"/releases/assets/"+strconv.FormatInt(assetID, 10), "application/octet-stream", token, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return c.statusErr(resp)
	}
	body := &readErrReader{r: resp.Body}
	n, err := io.Copy(w, io.LimitReader(body, MaxUploadBytes+1))
	if err != nil {
		if body.err != nil {
			if ctx.Err() != nil {
				return &ghError{"the asset download took longer than 10 minutes"}
			}
			return &ghError{"the asset download was interrupted"}
		}
		return storageErr(err) // writing the spool file failed
	}
	if n > MaxUploadBytes {
		return &http.MaxBytesError{Limit: MaxUploadBytes}
	}
	return nil
}
