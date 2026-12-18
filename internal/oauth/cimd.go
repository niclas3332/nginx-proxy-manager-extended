package oauth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	cimdMinTTL     = 5 * time.Minute
	cimdMaxTTL     = 24 * time.Hour
	cimdMaxEntries = 256

	cimdUnreachable = "client metadata not reachable"
	cimdInvalid     = "client metadata invalid"
)

type cimdEntry struct {
	client  Client
	expires time.Time
}

// validCIMDURL applies Ruling 14a to a client ID: an https URL with a path other than "/", no userinfo, query,
// fragment or dot segments, at most 2048 characters.
func validCIMDURL(id string) bool {
	if len(id) > maxURILen || !strings.HasPrefix(id, "https://") || strings.ContainsAny(id, "?# \t\r\n\"<>\\`") {
		return false
	}
	p, err := url.Parse(id)
	if err != nil || p.User != nil || p.Hostname() == "" || p.Path == "" || p.Path == "/" {
		return false
	}
	for _, seg := range strings.Split(p.EscapedPath(), "/") {
		if dec, err := url.PathUnescape(seg); err != nil || dec == "." || dec == ".." {
			return false
		}
	}
	return true
}

// cimdDocument is the part of a client metadata document npme reads.
type cimdDocument struct {
	ClientID                string   `json:"client_id"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	ClientName              string   `json:"client_name"`
	ClientURI               string   `json:"client_uri"`
}

// resolveCIMD returns the client of a metadata document URL, from the cache or fetched (Rulings 14a, 15).
func (s *Service) resolveCIMD(ctx context.Context, id string) (Client, *Error) {
	if !validCIMDURL(id) {
		return Client{}, oerr(http.StatusBadRequest, "invalid_client", cimdInvalid)
	}
	now := s.now()
	s.mu.Lock()
	if e, ok := s.cimdCache[id]; ok && now.Before(e.expires) {
		s.mu.Unlock()
		return e.client, nil
	}
	s.mu.Unlock()

	c, ttl, oe := s.fetchCIMD(ctx, id)
	if oe != nil {
		return Client{}, oe
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cimdCache) >= cimdMaxEntries {
		var oldest string
		for k, e := range s.cimdCache {
			if !now.Before(e.expires) {
				delete(s.cimdCache, k)
			} else if oldest == "" || e.expires.Before(s.cimdCache[oldest].expires) {
				oldest = k
			}
		}
		if len(s.cimdCache) >= cimdMaxEntries {
			delete(s.cimdCache, oldest)
		}
	}
	s.cimdCache[id] = cimdEntry{client: c, expires: now.Add(ttl)}
	return c, nil
}

// fetchCIMD loads and checks the document. Errors are invalid_client with the class only (no text of the document).
func (s *Service) fetchCIMD(ctx context.Context, id string) (Client, time.Duration, *Error) {
	fail := func(class string, attrs ...any) (Client, time.Duration, *Error) {
		s.log.Debug("oauth client metadata document refused", append([]any{"client_id", id, "class", class}, attrs...)...)
		return Client{}, 0, oerr(http.StatusBadRequest, "invalid_client", class)
	}
	ctx, cancel := context.WithTimeout(ctx, cimdTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return fail(cimdInvalid)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.cimd.Do(req)
	if err != nil {
		return fail(cimdUnreachable)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail(cimdUnreachable, "status", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, cimdMaxBytes+1))
	if err != nil {
		return fail(cimdUnreachable)
	}
	if len(body) > cimdMaxBytes {
		return fail(cimdInvalid, "reason", "too large")
	}
	var doc cimdDocument
	if err := json.Unmarshal(body, &doc); err != nil || !strings.HasPrefix(strings.TrimSpace(string(body)), "{") {
		return fail(cimdInvalid, "reason", "not a JSON object")
	}
	if doc.ClientID != id {
		return fail(cimdInvalid, "reason", "client_id mismatch")
	}
	if doc.TokenEndpointAuthMethod != "" && doc.TokenEndpointAuthMethod != "none" {
		return fail(cimdInvalid, "reason", "token_endpoint_auth_method")
	}
	if len(doc.RedirectURIs) < 1 || len(doc.RedirectURIs) > maxRedirectURIs {
		return fail(cimdInvalid, "reason", "redirect_uris count")
	}
	for _, u := range doc.RedirectURIs {
		if !ValidRedirectURI(u) {
			return fail(cimdInvalid, "reason", "redirect_uris")
		}
	}
	c := Client{ID: id, Kind: KindCIMD, Name: cleanName(doc.ClientName), ClientURI: cleanClientURI(doc.ClientURI),
		RedirectURIs: doc.RedirectURIs, Verified: true}
	if c.Name == "" {
		p, _ := url.Parse(id)
		c.Name = p.Host
	}
	return c, cacheTTL(resp.Header.Get("Cache-Control")), nil
}

// cacheTTL is max-age clamped to 5 min–24 h; no-store, no-cache or no max-age → 5 min.
func cacheTTL(cc string) time.Duration {
	ttl := time.Duration(0)
	for _, part := range strings.Split(cc, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch strings.ToLower(k) {
		case "no-store", "no-cache":
			return cimdMinTTL
		case "max-age":
			if n, err := strconv.Atoi(strings.Trim(v, `"`)); err == nil && n > 0 {
				ttl = time.Duration(min(n, int(cimdMaxTTL/time.Second))) * time.Second
			}
		}
	}
	return min(max(ttl, cimdMinTTL), cimdMaxTTL)
}
