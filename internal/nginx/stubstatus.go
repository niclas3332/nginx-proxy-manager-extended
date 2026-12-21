package nginx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// StubStatusSocket is the unix socket of the stub_status server (Options.StubStatusSocket) of runDir.
func StubStatusSocket(runDir string) string { return filepath.Join(runDir, "nginx", "status.sock") }

// StubStatus reads the stub_status page from the unix socket: the active connections, the total number of client
// requests and the number of worker processes (-1 when /proc cannot tell). The pid of the master comes from pidFile.
// The page is read with a 64 KiB cap.
func StubStatus(ctx context.Context, socket, pidFile string) (active, requests, workers int64, err error) {
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
		DisableKeepAlives: true,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://nginx-status/status", nil)
	if err != nil {
		return 0, 0, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("nginx status: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, 0, fmt.Errorf("nginx status: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return 0, 0, 0, fmt.Errorf("nginx status: %w", err)
	}
	active, requests, err = ParseStubStatus(string(body))
	if err != nil {
		return 0, 0, 0, err
	}
	workers = -1
	if b, rerr := os.ReadFile(pidFile); rerr == nil {
		if pid, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil {
			workers = countWorkers(pid)
		}
	}
	return active, requests, workers, nil
}

// ParseStubStatus reads "Active connections: N" and the third counter of the line under "server accepts handled
// requests".
func ParseStubStatus(page string) (active, requests int64, err error) {
	sc := bufio.NewScanner(strings.NewReader(page))
	var haveActive, haveReqs, counters bool
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "Active connections:"):
			active, err = strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "Active connections:")), 10, 64)
			if err != nil {
				return 0, 0, errors.New("nginx status: unexpected page")
			}
			haveActive = true
		case strings.HasPrefix(line, "server accepts handled requests"):
			counters = true
		case counters:
			f := strings.Fields(line)
			if len(f) != 3 {
				return 0, 0, errors.New("nginx status: unexpected page")
			}
			requests, err = strconv.ParseInt(f[2], 10, 64)
			if err != nil {
				return 0, 0, errors.New("nginx status: unexpected page")
			}
			haveReqs, counters = true, false
		}
	}
	if !haveActive || !haveReqs {
		return 0, 0, errors.New("nginx status: unexpected page")
	}
	return active, requests, nil
}
