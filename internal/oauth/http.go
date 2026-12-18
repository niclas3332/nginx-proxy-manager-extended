package oauth

import (
	"encoding/json"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// Paths served by Handler (Ruling 12, G6: no root protected resource document).
const (
	PathProtectedResource = "/.well-known/oauth-protected-resource/mcp"
	PathAuthServer        = "/.well-known/oauth-authorization-server"
	PathAuthorize         = "/oauth/authorize"
	PathToken             = "/oauth/token"
	PathRegister          = "/oauth/register"
	PathRevoke            = "/oauth/revoke"

	// ConsentPath is the SPA page the authorization endpoint sends the browser to.
	ConsentPath = "/oauth/consent"
	// ResourcePath is the path of the only protected resource.
	ResourcePath = "/mcp"

	// maxFormBytes caps the bodies of the token and revocation requests.
	maxFormBytes = 16 << 10
)

// Paths lists every path Handler serves; the server routes each of them to it on both listeners.
var Paths = []string{PathProtectedResource, PathAuthServer, PathAuthorize, PathToken, PathRegister, PathRevoke}

// errAdminOnly is the answer of every endpoint without an admin request (Ruling 11).
func errAdminOnly() *Error {
	return oerr(http.StatusNotFound, "invalid_request", "OAuth is only available through the admin domain.")
}

// Handler serves the OAuth endpoints. origin returns the admin origin of a request ("https://<host[:port]>"); false
// (no admin request) answers 404. The issuer is the origin, the only resource <origin>/mcp.
func (s *Service) Handler(origin func(*http.Request) (string, bool)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveHTTP(w, r, origin) })
}

func (s *Service) serveHTTP(w http.ResponseWriter, r *http.Request, originOf func(*http.Request) (string, bool)) {
	path := r.URL.Path
	page := path == PathAuthorize // the authorization endpoint is a browser navigation: errors are text pages
	fail := func(e *Error) {
		if page {
			writePage(w, e)
		} else {
			writeError(w, e)
		}
	}
	if !page { // browser-based clients (MCP Inspector) call these cross-origin, without credentials
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}
	origin, ok := originOf(r)
	if !ok {
		fail(errAdminOnly())
		return
	}
	set, err := s.Settings(r.Context())
	if err != nil {
		s.log.Error("oauth: read settings", "error", err)
		fail(oerr(http.StatusInternalServerError, "server_error", "The OAuth settings cannot be read."))
		return
	}
	if !set.Enabled {
		fail(oerr(http.StatusNotFound, "invalid_request", "OAuth is turned off."))
		return
	}
	method := http.MethodPost
	if path == PathProtectedResource || path == PathAuthServer || page {
		method = http.MethodGet
	}
	if !page && r.Method == http.MethodOptions {
		h := w.Header()
		h.Set("Access-Control-Allow-Methods", method+", OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version")
		h.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		fail(oerr(http.StatusMethodNotAllowed, "invalid_request", "Use "+method+" for this endpoint."))
		return
	}
	ctx := r.Context()
	ip := hostOf(r.RemoteAddr)
	resource := origin + ResourcePath
	switch path {
	case PathProtectedResource:
		writeJSON(w, http.StatusOK, protectedResource{
			Resource: resource, AuthorizationServers: []string{origin}, ScopesSupported: scopesSupported(),
			BearerMethodsSupported: []string{"header"}, ResourceName: "npme",
		})
	case PathAuthServer:
		m := authServerMeta{
			Issuer: origin, AuthorizationEndpoint: origin + PathAuthorize, TokenEndpoint: origin + PathToken,
			RevocationEndpoint: origin + PathRevoke, ResponseTypesSupported: []string{"code"},
			GrantTypesSupported:                        []string{"authorization_code", "refresh_token"},
			CodeChallengeMethodsSupported:              []string{"S256"},
			TokenEndpointAuthMethodsSupported:          []string{"none", "client_secret_basic", "client_secret_post"},
			RevocationEndpointAuthMethodsSupported:     []string{"none", "client_secret_basic", "client_secret_post"},
			ScopesSupported:                            scopesSupported(),
			ClientIDMetadataDocumentSupported:          set.ClientMetadataDocuments,
			AuthorizationResponseIssParameterSupported: true,
		}
		if set.DynamicRegistration {
			m.RegistrationEndpoint = origin + PathRegister
		}
		writeJSON(w, http.StatusOK, m)
	case PathAuthorize:
		id, e := s.Authorize(ctx, origin, resource, r.URL.Query(), ip)
		if e != nil {
			fail(e)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Location", ConsentPath+"?request="+url.QueryEscape(id))
		w.WriteHeader(http.StatusSeeOther)
	case PathToken:
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		form, e := readForm(r)
		if e != nil {
			fail(e)
			return
		}
		user, pass, basic := r.BasicAuth()
		tr, e := s.Token(ctx, resource, form, Basic{User: user, Password: pass, OK: basic}, ip)
		if e != nil {
			if e.Status == http.StatusUnauthorized && basic {
				w.Header().Set("WWW-Authenticate", `Basic realm="npme"`)
			}
			fail(e)
			return
		}
		writeJSON(w, http.StatusOK, tr)
	case PathRegister:
		w.Header().Set("Cache-Control", "no-store")
		// RFC 7591 §3.1: a JSON body. Refusing other media types also stops "simple" cross-site form posts.
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
			fail(oerr(http.StatusUnsupportedMediaType, "invalid_client_metadata", "The body must be application/json."))
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxRegistrationBytes+1))
		if err != nil {
			fail(oerr(http.StatusBadRequest, "invalid_request", "The request body cannot be read."))
			return
		}
		out, e := s.Register(ctx, body, ip)
		if e != nil {
			fail(e)
			return
		}
		writeJSON(w, http.StatusCreated, out)
	case PathRevoke:
		form, e := readForm(r)
		if e != nil {
			fail(e)
			return
		}
		user, pass, basic := r.BasicAuth()
		s.Revoke(ctx, form, Basic{User: user, Password: pass, OK: basic})
		w.WriteHeader(http.StatusOK)
	default:
		fail(oerr(http.StatusNotFound, "invalid_request", "There is no OAuth endpoint at this path."))
	}
}

// protectedResource is the RFC 9728 document of <origin>/mcp.
type protectedResource struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ResourceName           string   `json:"resource_name"`
}

// authServerMeta is the RFC 8414 document of the authorization server.
type authServerMeta struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	RegistrationEndpoint                       string   `json:"registration_endpoint,omitempty"`
	RevocationEndpoint                         string   `json:"revocation_endpoint"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	RevocationEndpointAuthMethodsSupported     []string `json:"revocation_endpoint_auth_methods_supported"`
	ScopesSupported                            []string `json:"scopes_supported"`
	ClientIDMetadataDocumentSupported          bool     `json:"client_id_metadata_document_supported"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
}

// scopesSupported is every npme scope and offline_access.
func scopesSupported() []string {
	out := make([]string, 0, len(authz.AllScopes)+1)
	for _, sc := range authz.AllScopes {
		out = append(out, string(sc))
	}
	return append(out, "offline_access")
}

// readForm reads an application/x-www-form-urlencoded body of at most 16 KiB (the query string is not used).
func readForm(r *http.Request) (url.Values, *Error) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/x-www-form-urlencoded" {
		return nil, oerr(http.StatusBadRequest, "invalid_request", "The body must be application/x-www-form-urlencoded.")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxFormBytes+1))
	if err != nil {
		return nil, oerr(http.StatusBadRequest, "invalid_request", "The request body cannot be read.")
	}
	if len(body) > maxFormBytes {
		return nil, oerr(http.StatusBadRequest, "invalid_request", "The request body is larger than 16 KiB.")
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, oerr(http.StatusBadRequest, "invalid_request", "The request body is not a valid form.")
	}
	return form, nil
}

func setRetryAfter(w http.ResponseWriter, e *Error) {
	if e.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(max(int(math.Ceil(e.RetryAfter.Seconds())), 1)))
	}
}

// writeError writes the RFC 6749 §5.2 / RFC 7591 §3.2.2 error JSON.
func writeError(w http.ResponseWriter, e *Error) {
	setRetryAfter(w, e)
	writeJSON(w, e.Status, map[string]string{"error": e.Code, "error_description": e.Description})
}

// writePage writes the plain-text error page of the authorization endpoint. It never redirects: the client's
// redirect URI is only used after the admin decided on the consent page.
func writePage(w http.ResponseWriter, e *Error) {
	setRetryAfter(w, e)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(e.Status)
	_, _ = io.WriteString(w, "The authorization request cannot be completed.\n\nError: "+e.Code+"\n"+e.Description+
		"\n\nClose this page and start the connection again in your application.\n")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// hostOf returns the IP part of a remote address ("ip:port"), or addr itself.
func hostOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}
