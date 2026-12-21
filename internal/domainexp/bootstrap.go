package domainexp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultBootstrapURL is the IANA RDAP bootstrap file for domain names.
	DefaultBootstrapURL = "https://data.iana.org/rdap/dns.json"

	bootstrapKey    = "domains.rdap_bootstrap"
	bootstrapMaxAge = 24 * time.Hour
	bootstrapMaxLen = 4 << 20
)

// bootstrapData is the cached bootstrap: TLD → RDAP base URL (https, ends with "/").
type bootstrapData struct {
	FetchedAt int64             `json:"fetched_at"` // unix ms
	TLDs      map[string]string `json:"tlds"`
}

// parseBootstrap reads the IANA file ({"services": [[["com","net"], ["https://…/"]], …]}). Only https URLs are kept.
func parseBootstrap(raw []byte) (map[string]string, error) {
	var doc struct {
		Services [][][]string `json:"services"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	out := map[string]string{}
	for _, svc := range doc.Services {
		if len(svc) != 2 {
			continue
		}
		base := ""
		for _, u := range svc[1] {
			if strings.HasPrefix(strings.ToLower(u), "https://") {
				base = u
				break
			}
		}
		if base == "" {
			continue
		}
		if !strings.HasSuffix(base, "/") {
			base += "/"
		}
		for _, tld := range svc[0] {
			out[strings.ToLower(tld)] = base
		}
	}
	if len(out) == 0 {
		return nil, errors.New("bootstrap: no services")
	}
	return out, nil
}

// rdapBase returns the RDAP base URL of a TLD ("" = the registry has no RDAP server). The bootstrap is cached 24 h
// in kv domains.rdap_bootstrap; when a refresh fails the last copy is kept.
func (s *Service) rdapBase(ctx context.Context, tld string) (string, error) {
	s.bsMu.Lock()
	defer s.bsMu.Unlock()
	now := s.now()
	if s.bs == nil {
		if v, ok, err := s.st.KVGet(ctx, bootstrapKey); err == nil && ok {
			var d bootstrapData
			if json.Unmarshal([]byte(v), &d) == nil && len(d.TLDs) > 0 {
				s.bs = &d
			}
		}
	}
	if s.bs == nil || now.Sub(time.UnixMilli(s.bs.FetchedAt)) >= bootstrapMaxAge {
		tlds, err := s.fetchBootstrap(ctx)
		switch {
		case err == nil:
			s.bs = &bootstrapData{FetchedAt: now.UnixMilli(), TLDs: tlds}
			if b, merr := json.Marshal(s.bs); merr == nil {
				if kerr := s.st.KVSet(ctx, bootstrapKey, string(b)); kerr != nil {
					s.log.Warn("domain expiry: storing the RDAP bootstrap failed", "error", kerr)
				}
			}
		case s.bs == nil:
			return "", err
		default:
			s.log.Warn("domain expiry: refreshing the RDAP bootstrap failed, keeping the last copy", "error", err)
			s.bs.FetchedAt = now.Add(-bootstrapMaxAge + time.Hour).UnixMilli() // try again in an hour
		}
	}
	return s.bs.TLDs[strings.ToLower(tld)], nil
}

func (s *Service) fetchBootstrap(ctx context.Context) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.bootstrapURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", s.userAgent)
	resp, err := s.hc.Do(req)
	if err != nil {
		return nil, errors.New("bootstrap: " + errorClass(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bootstrap: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, bootstrapMaxLen+1))
	if err != nil || len(b) > bootstrapMaxLen {
		return nil, errors.New("bootstrap: unreadable answer")
	}
	return parseBootstrap(b)
}
