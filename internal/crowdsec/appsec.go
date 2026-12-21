package crowdsec

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
)

// AppSec (P18 g3a #4): a host with CrowdSec AppSec sends every request through nginx auth_request to the AppSec
// socket (headers X-Real-IP, X-NPME-Method, X-NPME-URI plus the client's headers, never the body). npme asks the
// CrowdSec AppSec component and answers 200 (allow) or 403 (block). A failed or slow check (500 ms) allows the
// request (fail open, counted as error).

const appsecTimeout = 500 * time.Millisecond

// AppSecHeader is the answer header of a block (value appsec): nginx sets the access log field blk from it.
const AppSecHeader = "X-NPME-AppSec"

// hopHeaders are not forwarded to the AppSec component (hop-by-hop, npme's own and the AppSec control headers a
// client could forge).
var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade", "Te", "Trailer",
	"Content-Length", "X-Real-Ip", "X-Npme-Method", "X-Npme-Uri", "X-Npme-Proxied"}

// AppSecHandler is the handler of the AppSec socket. client nil = a client without environment proxies and redirects.
func (s *Service) AppSecHandler(client *http.Client) http.Handler {
	if client == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		t.MaxIdleConnsPerHost = 32
		client = &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch s.appsecCheck(r, client) {
		case http.StatusForbidden:
			s.m.CrowdSecAppSec("block")
			s.count(analytics.CSAppSecBlock)
			// nginx copies it into the access log field blk (auth_request_set $npme_blk): the request was refused by AppSec
			w.Header().Set(AppSecHeader, analytics.BlockedAppSec)
			w.WriteHeader(http.StatusForbidden)
		case http.StatusOK:
			s.m.CrowdSecAppSec("allow")
			w.WriteHeader(http.StatusOK)
		default:
			s.m.CrowdSecAppSec("error")
			w.WriteHeader(http.StatusOK) // fail open
		}
	})
}

// appsecCheck returns 200 (allow), 403 (block) or 0 (the check failed).
func (s *Service) appsecCheck(r *http.Request, client *http.Client) int {
	u, key, ok := s.AppSecConfig()
	if !ok {
		return 0
	}
	ip, err := netip.ParseAddr(r.Header.Get("X-Real-IP"))
	if err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(r.Context(), appsecTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0
	}
	for k, v := range r.Header {
		if !isHop(k) && !strings.HasPrefix(strings.ToLower(k), "x-crowdsec-") {
			req.Header[k] = v
		}
	}
	method := r.Header.Get("X-NPME-Method")
	if method == "" {
		method = http.MethodGet
	}
	req.Header.Set("X-Crowdsec-Appsec-Ip", ip.WithZone("").Unmap().String())
	req.Header.Set("X-Crowdsec-Appsec-Uri", r.Header.Get("X-NPME-URI"))
	req.Header.Set("X-Crowdsec-Appsec-Host", r.Host)
	req.Header.Set("X-Crowdsec-Appsec-Verb", method)
	req.Header.Set("X-Crowdsec-Appsec-Api-Key", key)
	if ua := r.Header.Get("User-Agent"); ua != "" {
		req.Header.Set("X-Crowdsec-Appsec-User-Agent", ua)
	}
	resp, err := client.Do(req)
	if err != nil {
		s.logError("crowdsec: the AppSec check failed; requests are allowed", classify(err))
		return 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch resp.StatusCode {
	case http.StatusOK:
		return http.StatusOK
	case http.StatusForbidden:
		return http.StatusForbidden
	case http.StatusUnauthorized:
		s.logError("crowdsec: the AppSec component rejected the bouncer key; requests are allowed", ErrKeyRejected)
	default:
		s.logError("crowdsec: the AppSec check failed; requests are allowed", classError("HTTP "+http.StatusText(resp.StatusCode)))
	}
	return 0
}

func isHop(k string) bool {
	for _, h := range hopHeaders {
		if strings.EqualFold(h, k) {
			return true
		}
	}
	return false
}
