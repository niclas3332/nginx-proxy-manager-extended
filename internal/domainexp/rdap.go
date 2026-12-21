package domainexp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	requestTimeout = 10 * time.Second
	maxBody        = 1 << 20
	maxRedirects   = 3

	// NoExpiryNote is the note of a domain whose registry publishes no expiry date.
	NoExpiryNote = "This registry does not publish an expiry date"
)

// States of a domain result.
const (
	StateOK       = "ok"
	StateUnknown  = "unknown"
	StateNotFound = "not_found"
	StateError    = "error"
)

var errRedirectRefused = errors.New("redirect refused")

// outcome is the answer of one RDAP query.
type outcome struct {
	State     string
	ExpiresAt time.Time
	Registrar string
	Note      string
}

// wait enforces at most one request per second per RDAP host.
func (s *Service) wait(ctx context.Context, host string) error {
	for {
		s.gapMu.Lock()
		now := time.Now()
		next := s.last[host].Add(s.minGap)
		if !now.Before(next) {
			s.last[host] = now
			s.gapMu.Unlock()
			return nil
		}
		s.gapMu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(next.Sub(now)):
		}
	}
}

// redirectPolicy follows at most 3 redirects, https only (thin registries refer to registrars).
func (s *Service) redirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects || req.URL.Scheme != "https" {
		return errRedirectRefused
	}
	return s.wait(req.Context(), req.URL.Host)
}

// query asks the RDAP server at base about domain.
func (s *Service) query(ctx context.Context, base, domain string) outcome {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" {
		return outcome{State: StateError, Note: "invalid registry address"}
	}
	if err := s.wait(ctx, u.Host); err != nil {
		return outcome{State: StateError, Note: errorClass(err)}
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"domain/"+url.PathEscape(domain), nil)
	if err != nil {
		return outcome{State: StateError, Note: "invalid registry address"}
	}
	req.Header.Set("Accept", "application/rdap+json")
	req.Header.Set("User-Agent", s.userAgent)
	resp, err := s.hc.Do(req)
	if err != nil {
		return outcome{State: StateError, Note: errorClass(err)}
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return outcome{State: StateNotFound, Note: "The registry does not know this domain"}
	case resp.StatusCode == http.StatusTooManyRequests:
		return outcome{State: StateError, Note: "rate limited by the registry"}
	case resp.StatusCode != http.StatusOK:
		return outcome{State: StateError, Note: "HTTP " + strconv.Itoa(resp.StatusCode)}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return outcome{State: StateError, Note: errorClass(err)}
	}
	if len(b) > maxBody {
		return outcome{State: StateError, Note: "answer too large"}
	}
	return parseRDAP(b)
}

type rdapDomain struct {
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities []struct {
		Roles      []string `json:"roles"`
		VCardArray []any    `json:"vcardArray"`
	} `json:"entities"`
}

func parseRDAP(b []byte) outcome {
	var d rdapDomain
	if err := json.Unmarshal(b, &d); err != nil {
		return outcome{State: StateError, Note: "invalid answer"}
	}
	out := outcome{State: StateUnknown, Note: NoExpiryNote}
	for _, e := range d.Events {
		if !strings.EqualFold(e.Action, "expiration") {
			continue
		}
		t, err := time.Parse(time.RFC3339, e.Date)
		if err != nil {
			return outcome{State: StateError, Note: "invalid expiry date"}
		}
		out = outcome{State: StateOK, ExpiresAt: t.UTC()}
		break
	}
	for _, e := range d.Entities {
		for _, r := range e.Roles {
			if strings.EqualFold(r, "registrar") {
				if name := vcardName(e.VCardArray); name != "" {
					out.Registrar = name
				}
			}
		}
	}
	return out
}

// vcardName returns the "fn" value of a jCard (["vcard", [["fn", {}, "text", "Name"], …]]).
func vcardName(v []any) string {
	if len(v) < 2 {
		return ""
	}
	props, _ := v[1].([]any)
	for _, p := range props {
		row, _ := p.([]any)
		if len(row) >= 4 && row[0] == "fn" {
			if s, ok := row[3].(string); ok {
				if len(s) > 100 {
					s = s[:100]
				}
				return s
			}
		}
	}
	return ""
}

// errorClass reduces a request error to a fixed text: no addresses, URLs or response text.
func errorClass(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, errRedirectRefused):
		return "redirect refused"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, new(*url.Error)):
		return "connection failed"
	}
	return "request failed"
}
