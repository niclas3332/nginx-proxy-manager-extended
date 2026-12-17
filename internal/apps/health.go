package apps

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// Checker probes one instance of an app on 127.0.0.1:port; nil means healthy.
type Checker interface {
	Check(ctx context.Context, port int) error
}

// defaultChecker is the health check of Ruling 17: Node apps answer HTTP on health_path, PHP apps the php-fpm ping.
func defaultChecker(a App) Checker {
	if a.Runtime == RuntimePHP {
		return fcgiChecker{}
	}
	return newHTTPChecker(a.Config.HealthPath)
}

// httpChecker sends GET http://127.0.0.1:<port><Path> with User-Agent npme-health; status 100–499 is healthy.
type httpChecker struct {
	Path   string
	Client *http.Client
}

// newHTTPChecker returns a checker with a 5 s timeout that follows no redirect (a 3xx is healthy) and never uses
// a proxy from the environment.
func newHTTPChecker(path string) *httpChecker {
	return &httpChecker{Path: path, Client: &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             nil,
			DialContext:       (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *httpChecker) Check(ctx context.Context, port int) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+c.Path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "npme-health")
	resp, err := c.Client.Do(req)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("health check: HTTP %d", resp.StatusCode)
	}
	return nil
}

// fcgiChecker sends the php-fpm ping (FastCGI GET /__npme_ping) and expects "pong".
type fcgiChecker struct{}

func (fcgiChecker) Check(ctx context.Context, port int) error {
	return fcgiPing(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}
