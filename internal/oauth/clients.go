package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	KindDCR  = "dcr"
	KindCIMD = "cimd"
	// KindConfidential is a client an admin registered in npme, with a client secret (client_secret_basic or
	// client_secret_post at the token endpoint).
	KindConfidential = "confidential"
	// secretPrefix marks client secrets of confidential clients (secret scanners).
	secretPrefix = "npmocs_"

	maxRegistrationBytes = 16 << 10
	maxRedirectURIs      = 10
	maxURILen            = 2048
	maxClientNameRunes   = 100
	// maxDCRClients caps the stored DCR clients; the prune removes the oldest without a grant.
	maxDCRClients = 200
)

// ErrClientNotFound: DeleteClient of an unknown client.
var ErrClientNotFound = errors.New("oauth: client not found")

// Client is an OAuth client: a DCR row or a client metadata document (CIMD).
type Client struct {
	ID, Kind, Name, ClientURI string // Kind "dcr" | "cimd"
	RedirectURIs              []string
	CreatedAt, LastUsedAt     time.Time
	ActiveGrants              int
	Verified                  bool // cimd: identified by its own URL; only the URL host is verified, never the name
}

// VerifiedHost is the host of a CIMD client's ID URL, the only verified part of a client; "" for DCR clients.
func (c Client) VerifiedHost() string {
	if c.Kind != KindCIMD {
		return ""
	}
	p, err := url.Parse(c.ID)
	if err != nil {
		return ""
	}
	return p.Host
}

// DisplayLabel is the client name marked as not verified, with the verified host for CIMD clients:
// "Name (name not verified)" or "Name (name not verified, client host example.com)".
func (c Client) DisplayLabel() string {
	if h := c.VerifiedHost(); h != "" {
		return c.Name + " (name not verified, client host " + h + ")"
	}
	return c.Name + " (name not verified)"
}

var (
	schemeRe       = regexp.MustCompile(`^[a-z][a-z0-9+.-]{2,}$`)
	blockedSchemes = map[string]bool{"javascript": true, "data": true, "file": true, "vbscript": true, "about": true, "blob": true}
	loopbackHosts  = map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
)

// ValidRedirectURI applies Ruling 16: https (any host), http only on localhost/127.0.0.1/[::1], or a custom scheme
// of native clients; no fragment, no userinfo, no whitespace, at most 2048 characters.
func ValidRedirectURI(u string) bool {
	if u == "" || len(u) > maxURILen || strings.ContainsAny(u, "# \t\r\n\"<>\\`") {
		return false
	}
	i := strings.IndexByte(u, ':')
	if i <= 0 || !schemeRe.MatchString(u[:i]) || len(u) == i+1 {
		return false
	}
	scheme := u[:i]
	p, err := url.Parse(u)
	if err != nil || p.User != nil || p.Fragment != "" {
		return false
	}
	switch scheme {
	case "https":
		return p.Host != "" && p.Hostname() != ""
	case "http":
		return loopbackHosts[p.Hostname()]
	}
	return !blockedSchemes[scheme]
}

// RedirectMatches reports whether got is one of the registered redirect URIs: exact string comparison, except that a
// loopback http URI may use another port (RFC 8252 §7.3).
func RedirectMatches(registered []string, got string) bool {
	if !ValidRedirectURI(got) {
		return false
	}
	for _, r := range registered {
		if r == got {
			return true
		}
	}
	g, err := url.Parse(got)
	if err != nil || g.Scheme != "http" || !loopbackHosts[g.Hostname()] {
		return false
	}
	for _, r := range registered {
		p, err := url.Parse(r)
		if err != nil || p.Scheme != "http" || !strings.HasPrefix(r, "http://") {
			continue
		}
		if p.Hostname() == g.Hostname() && p.EscapedPath() == g.EscapedPath() && p.RawQuery == g.RawQuery &&
			p.ForceQuery == g.ForceQuery {
			return true
		}
	}
	return false
}

// cleanName removes control and format characters (bidi overrides), trims it and cuts it to 100 characters.
func cleanName(v string) string {
	v = strings.ToValidUTF8(v, "")
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, v)
	v = strings.TrimSpace(v)
	if r := []rune(v); len(r) > maxClientNameRunes {
		v = strings.TrimSpace(string(r[:maxClientNameRunes]))
	}
	return v
}

// cleanClientURI returns v when it is an https URL of at most 2048 characters without userinfo, else "".
func cleanClientURI(v string) string {
	if v == "" || len(v) > maxURILen || strings.ContainsAny(v, " \t\r\n\"<>\\`") {
		return ""
	}
	p, err := url.Parse(v)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || !strings.HasPrefix(v, "https://") {
		return ""
	}
	return v
}

// registration is the part of an RFC 7591 request npme reads. logo_uri, jwks and software_statement are ignored.
type registration struct {
	RedirectURIs  []string `json:"redirect_uris"`
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
	ClientName    string   `json:"client_name"`
	ClientURI     string   `json:"client_uri"`
}

type registrationAnswer struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name"`
	ClientURI               string   `json:"client_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

func subset(values []string, allowed ...string) bool {
	for _, v := range values {
		ok := false
		for _, a := range allowed {
			ok = ok || v == a
		}
		if !ok {
			return false
		}
	}
	return true
}

// CreateClient registers a confidential client (an admin action, Ruling P18-3b): name 1 to 100 characters, 1 to 10
// redirect URIs (Ruling 16). It returns the client and its secret, which is shown once (only its SHA-256 is
// stored). With dryRun it validates and stores nothing (the secret is empty). Errors are *hosts.ValidationError.
func (s *Service) CreateClient(ctx context.Context, name string, redirectURIs []string, dryRun bool) (Client, string, error) {
	c := Client{Kind: KindConfidential, Name: cleanName(name), RedirectURIs: redirectURIs, CreatedAt: s.now().UTC()}
	if c.Name == "" {
		return Client{}, "", &hosts.ValidationError{Field: "name", Reason: "must be 1 to 100 characters"}
	}
	if len(redirectURIs) < 1 || len(redirectURIs) > maxRedirectURIs {
		return Client{}, "", &hosts.ValidationError{Field: "redirect_uris", Reason: "needs 1 to 10 entries"}
	}
	for _, u := range redirectURIs {
		if !ValidRedirectURI(u) {
			return Client{}, "", &hosts.ValidationError{Field: "redirect_uris",
				Reason: "every entry must be https, http on localhost, or a native app scheme, without a fragment: " + u}
		}
	}
	if dryRun {
		return c, "", nil
	}
	uid, err := uuid.NewV7()
	if err != nil {
		return Client{}, "", err
	}
	c.ID = uid.String()
	secret := secretPrefix + randomString(32)
	if err := s.insertClient(ctx, c, hashSecret(secret), ""); err != nil {
		return Client{}, "", err
	}
	return c, secret, nil
}

// Register runs RFC 7591 dynamic client registration (Ruling 14b) and returns the 201 answer.
func (s *Service) Register(ctx context.Context, body []byte, ip string) (json.RawMessage, *Error) {
	set, err := s.Settings(ctx)
	if err != nil {
		return nil, oerr(http.StatusInternalServerError, "server_error", "The OAuth settings cannot be read.")
	}
	if !set.Enabled || !set.DynamicRegistration {
		return nil, oerr(http.StatusNotFound, "invalid_request", "Dynamic client registration is turned off.")
	}
	if wait, ok := s.registrations.take(ip, s.now()); !ok {
		e := oerr(http.StatusTooManyRequests, "temporarily_unavailable", "Too many registrations from this address.")
		e.RetryAfter = wait
		return nil, e
	}
	if len(body) > maxRegistrationBytes {
		return nil, oerr(http.StatusBadRequest, "invalid_client_metadata", "The registration request is too large.")
	}
	var reg registration
	if err := json.Unmarshal(body, &reg); err != nil {
		return nil, oerr(http.StatusBadRequest, "invalid_client_metadata", "The registration request is not a valid JSON object.")
	}
	if len(reg.RedirectURIs) < 1 || len(reg.RedirectURIs) > maxRedirectURIs {
		return nil, oerr(http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris needs 1 to 10 entries.")
	}
	for _, u := range reg.RedirectURIs {
		if !ValidRedirectURI(u) {
			return nil, oerr(http.StatusBadRequest, "invalid_redirect_uri",
				"Redirect URIs must be https, http on localhost, or a native app scheme, without a fragment.")
		}
	}
	if !subset(reg.GrantTypes, "authorization_code", "refresh_token") {
		return nil, oerr(http.StatusBadRequest, "invalid_client_metadata", "Only the grant types authorization_code and refresh_token are supported.")
	}
	if !subset(reg.ResponseTypes, "code") {
		return nil, oerr(http.StatusBadRequest, "invalid_client_metadata", "Only the response type code is supported.")
	}
	n, err := s.countDCR(ctx)
	if err != nil {
		return nil, oerr(http.StatusInternalServerError, "server_error", "The registration could not be stored.")
	}
	if n >= maxDCRClients {
		return nil, oerr(http.StatusServiceUnavailable, "temporarily_unavailable", "Too many registered clients; try again later.")
	}
	c := Client{Kind: KindDCR, Name: cleanName(reg.ClientName), ClientURI: cleanClientURI(reg.ClientURI),
		RedirectURIs: reg.RedirectURIs, CreatedAt: s.now().UTC()}
	if c.Name == "" {
		c.Name = defaultName(reg.RedirectURIs[0])
	}
	uid, err := uuid.NewV7()
	if err != nil {
		return nil, oerr(http.StatusInternalServerError, "server_error", "The registration could not be stored.")
	}
	c.ID = uid.String()
	if err := s.insertClient(ctx, c, "", ip); err != nil {
		return nil, oerr(http.StatusInternalServerError, "server_error", "The registration could not be stored.")
	}
	s.audit(ctx, authz.Principal{Kind: authz.PrincipalAnonymous}, ip, "oauth.client_registered", "oauth_client", c.ID,
		map[string]any{"client_id": c.ID, "client_name": c.Name, "redirect_hosts": redirectHosts(c.RedirectURIs)})
	out, err := json.Marshal(registrationAnswer{
		ClientID: c.ID, ClientIDIssuedAt: c.CreatedAt.Unix(), ClientName: c.Name, ClientURI: c.ClientURI,
		RedirectURIs: c.RedirectURIs, GrantTypes: []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"}, TokenEndpointAuthMethod: "none",
	})
	if err != nil {
		return nil, oerr(http.StatusInternalServerError, "server_error", "The registration could not be stored.")
	}
	return out, nil
}

// defaultName is the host of a redirect URI, or "MCP client" when it has none.
func defaultName(redirect string) string {
	if p, err := url.Parse(redirect); err == nil && p.Hostname() != "" {
		return p.Hostname()
	}
	return "MCP client"
}

// RedirectHost is the host of a redirect URI, or its scheme for native app schemes without a host.
func RedirectHost(redirect string) string {
	p, err := url.Parse(redirect)
	if err != nil {
		return ""
	}
	if p.Host != "" {
		return p.Host
	}
	return p.Scheme + ":"
}

// LocalhostOnly reports whether every redirect URI is http(s) on localhost, 127.0.0.1 or [::1]: the consent page then
// warns to approve only a connection started on this computer.
func LocalhostOnly(uris []string) bool {
	for _, u := range uris {
		p, err := url.Parse(u)
		if err != nil || (p.Scheme != "http" && p.Scheme != "https") || !loopbackHosts[p.Hostname()] {
			return false
		}
	}
	return len(uris) > 0
}

// RedirectHosts returns the hosts of the redirect URIs (RedirectHost of each).
func RedirectHosts(uris []string) []string { return redirectHosts(uris) }

func redirectHosts(uris []string) []string {
	out := make([]string, 0, len(uris))
	for _, u := range uris {
		out = append(out, RedirectHost(u))
	}
	return out
}

// ResolveClient returns the client of clientID: an https URL is a client metadata document (fetched or from the
// cache), anything else a DCR or confidential row. DCR rows resolve also while registration is off.
func (s *Service) ResolveClient(ctx context.Context, clientID string) (Client, *Error) {
	if strings.HasPrefix(clientID, "https://") {
		set, err := s.Settings(ctx)
		if err != nil {
			return Client{}, oerr(http.StatusInternalServerError, "server_error", "The OAuth settings cannot be read.")
		}
		if !set.ClientMetadataDocuments {
			return Client{}, oerr(http.StatusBadRequest, "invalid_client", "Client metadata documents are turned off.")
		}
		return s.resolveCIMD(ctx, clientID)
	}
	if clientID == "" || len(clientID) > 64 {
		return Client{}, oerr(http.StatusBadRequest, "invalid_client", "Unknown client.")
	}
	c, ok, err := s.storedClient(ctx, clientID)
	if err != nil {
		return Client{}, oerr(http.StatusInternalServerError, "server_error", "The client cannot be read.")
	}
	if !ok {
		return Client{}, oerr(http.StatusBadRequest, "invalid_client", "Unknown client.")
	}
	return c, nil
}

// Clients lists the stored clients (DCR clients and CIMD clients with a grant), oldest first.
func (s *Service) Clients(ctx context.Context) ([]Client, error) { return s.listClients(ctx) }

// DeleteClient deletes a stored client and revokes all its grants. Its pending authorization requests and codes are
// dropped too. ErrClientNotFound when there is no row; authz.ErrGrantExceedsOwn (nothing changed) when covers
// (nil = no check) refuses a grant of an active grant of the client, checked in the same transaction as the delete.
func (s *Service) DeleteClient(ctx context.Context, id string, covers func(authz.Grant) bool) (revoked int, err error) {
	revoked, found, err := s.deleteClient(ctx, id, covers)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, ErrClientNotFound
	}
	s.mu.Lock()
	delete(s.cimdCache, id)
	for k, r := range s.requests {
		if r.Client.ID == id {
			delete(s.requests, k)
		}
	}
	for h, c := range s.codes {
		if c.client.ID == id {
			delete(s.codes, h)
		}
	}
	s.mu.Unlock()
	return revoked, nil
}
