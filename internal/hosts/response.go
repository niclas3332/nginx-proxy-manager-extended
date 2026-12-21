package hosts

import (
	"fmt"
	"slices"
	"strings"
)

// Response kinds (Response.Kind): what nginx answers to a request of a blocked address (the block checks: scanner
// and CrowdSec marker files, blocked ranges, blocked user agents; never the captcha or the admin host) or to a request
// a DoS limit refused.
const (
	// ResponseInherit (host fields only; "" too) uses the instance setting.
	ResponseInherit = "inherit"
	// ResponseClose closes the connection without an answer (status 444): the default for blocked addresses.
	ResponseClose = "close"
	// ResponseStatus answers an HTTP status code with npme's small built-in page or an empty body.
	ResponseStatus = "status"
	// ResponseSite answers with a static site of this instance and a status code: every path answers the site's
	// index.html, a file that exists under the site root (CSS, images) is served as it is.
	ResponseSite = "site"
)

// Bodies of a status response (Response.Body).
const (
	ResponseBodyPage  = "page"
	ResponseBodyEmpty = "empty"
)

// Default status codes of the responses.
const (
	DefaultBlockedStatus = 403
	DefaultLimitedStatus = 429
)

// Response is the answer to a blocked address or a limited request (host fields block_response and limit_response,
// the instance setting, the fleet default). Status is the HTTP status code of status and site (blocked 400–599 except
// 444, limited 429 or 503), Body page or empty (status only), SiteID the static site (site only). SiteName names the
// site instead of SiteID in the fleet default a controller shares (site IDs differ between instances). The JSON tags
// are the stored form (config_json, kv blocking.responses, the fleet copy).
type Response struct {
	Kind     string `json:"kind"`
	Status   int    `json:"status,omitempty"`
	Body     string `json:"body,omitempty"`
	SiteID   string `json:"site_id,omitempty"`
	SiteName string `json:"site_name,omitempty"`
}

// Responses are the instance's answers to a blocked address and to a limited request.
type Responses struct {
	Blocked Response `json:"blocked"`
	Limited Response `json:"limited"`
}

// DefaultResponses are the answers until an admin chooses others: blocked addresses get no answer (444), limited
// requests 429 with the built-in page.
func DefaultResponses() Responses {
	return Responses{Blocked: Response{Kind: ResponseClose},
		Limited: Response{Kind: ResponseStatus, Status: DefaultLimitedStatus, Body: ResponseBodyPage}}
}

// IsInherit reports whether r uses the instance setting (host fields only).
func (r Response) IsInherit() bool { return r.Kind == "" || r.Kind == ResponseInherit }

// Normalize fills the defaults of r (status 403 for blocked or 429 for limited, body page) and drops the fields its
// kind does not use, then validates it; limited selects the rules of the limit response. field is the JSON path for
// errors. byName allows SiteName instead of SiteID (the fleet default). An inherit response is left as it is.
func (r *Response) Normalize(field string, limited, byName bool) error {
	if r.IsInherit() {
		*r = Response{Kind: r.Kind}
		return r.Validate(field, limited, byName)
	}
	switch r.Kind {
	case ResponseClose:
		*r = Response{Kind: ResponseClose}
	case ResponseStatus:
		r.SiteID, r.SiteName = "", ""
		if r.Body == "" {
			r.Body = ResponseBodyPage
		}
	case ResponseSite:
		r.Body = ""
		r.SiteName = strings.TrimSpace(r.SiteName)
		if r.SiteID != "" || !byName {
			r.SiteName = ""
		}
	}
	if (r.Kind == ResponseStatus || r.Kind == ResponseSite) && r.Status == 0 {
		r.Status = DefaultBlockedStatus
		if limited {
			r.Status = DefaultLimitedStatus
		}
	}
	return r.Validate(field, limited, byName)
}

// Validate checks r (see Normalize). The kind inherit is allowed (the caller decides whether it may be).
func (r Response) Validate(field string, limited, byName bool) error {
	if r.IsInherit() {
		if r.Status != 0 || r.Body != "" || r.SiteID != "" || r.SiteName != "" {
			return invalid(field, "status, body and site are only allowed with kind status or site")
		}
		return nil
	}
	if !inList(r.Kind, ResponseClose, ResponseStatus, ResponseSite) {
		return invalid(field+".kind", "must be inherit, close, status or site")
	}
	if r.Kind == ResponseClose {
		if r.Status != 0 || r.Body != "" || r.SiteID != "" || r.SiteName != "" {
			return invalid(field, "close has no status, body or site")
		}
		return nil
	}
	if limited {
		if r.Status != 429 && r.Status != 503 {
			return invalid(field+".status", "must be 429 or 503")
		}
	} else if r.Status < 400 || r.Status > 599 || r.Status == 444 || r.Status == 499 {
		return invalid(field+".status", "must be between 400 and 599 (444 and 499 close the connection: use kind close)")
	}
	if r.Kind == ResponseStatus {
		if !inList(r.Body, ResponseBodyPage, ResponseBodyEmpty) {
			return invalid(field+".body", "must be page or empty")
		}
		if r.SiteID != "" || r.SiteName != "" {
			return invalid(field+".site_id", "only kind site has a site")
		}
		return nil
	}
	if r.Body != "" {
		return invalid(field+".body", "only kind status has a body")
	}
	switch {
	case r.SiteID != "":
		if r.SiteName != "" {
			return invalid(field+".site_name", "give the site by its ID or by its name, not both")
		}
		return validID(field+".site_id", r.SiteID)
	case byName && r.SiteName != "":
		if len(r.SiteName) > 63 || !siteNameRe.MatchString(r.SiteName) {
			return invalid(field+".site_name", "not a valid site name")
		}
		return nil
	}
	return invalid(field+".site_id", "required for kind site")
}

// Normalize normalizes both responses (byName: the fleet default names its sites).
func (rs *Responses) Normalize(byName bool) error {
	if rs.Blocked.IsInherit() {
		return invalid("blocked.kind", "must be close, status or site")
	}
	if rs.Limited.IsInherit() {
		return invalid("limited.kind", "must be close, status or site")
	}
	if err := rs.Blocked.Normalize("blocked", false, byName); err != nil {
		return err
	}
	return rs.Limited.Normalize("limited", true, byName)
}

// SiteIDs returns the site IDs the responses use (no duplicates).
func (rs Responses) SiteIDs() []string {
	var out []string
	for _, r := range []Response{rs.Blocked, rs.Limited} {
		if r.Kind == ResponseSite && r.SiteID != "" && !inList(r.SiteID, out...) {
			out = append(out, r.SiteID)
		}
	}
	return out
}

// BlockResponseKinds are the host kinds with block_response (every host with the block checks except honeypots, which
// answer with their own response) and LimitResponseKinds those with limit_response (the hosts with DoS limits).
var (
	BlockResponseKinds = []Kind{KindProxy, KindRedirect, KindDead, KindStatus, KindSite, KindApp}
	LimitResponseKinds = []Kind{KindProxy, KindSite, KindApp}
)

// validResponses checks the host fields block_response and limit_response (nil = inherit).
func (h *Host) validResponses() error {
	if r := h.BlockResponse; r != nil {
		if !containsKind(BlockResponseKinds, h.Kind) {
			return invalid("block_response", "only proxy, redirect, 404, status, site and app hosts have a block response")
		}
		if err := r.Validate("block_response", false, false); err != nil {
			return err
		}
	}
	if r := h.LimitResponse; r != nil {
		if !containsKind(LimitResponseKinds, h.Kind) {
			return invalid("limit_response", "only proxy, site and app hosts have a limit response")
		}
		if err := r.Validate("limit_response", true, false); err != nil {
			return err
		}
	}
	return nil
}

// normalizeResponses fills the defaults of the host's own responses; an inherit response is dropped (nil).
func (h *Host) normalizeResponses() error {
	for _, p := range []struct {
		r       **Response
		field   string
		limited bool
	}{{&h.BlockResponse, "block_response", false}, {&h.LimitResponse, "limit_response", true}} {
		if *p.r == nil {
			continue
		}
		if (*p.r).IsInherit() {
			if err := (*p.r).Validate(p.field, p.limited, false); err != nil {
				return err
			}
			*p.r = nil
			continue
		}
		c := **p.r
		if err := c.Normalize(p.field, p.limited, false); err != nil {
			return err
		}
		*p.r = &c
	}
	return nil
}

// ResponseSiteIDs returns the static sites the host answers with: its block and limit response and a honeypot's
// response (no duplicates).
func (h Host) ResponseSiteIDs() []string {
	var out []string
	add := func(id string) {
		if id != "" && !inList(id, out...) {
			out = append(out, id)
		}
	}
	for _, r := range []*Response{h.BlockResponse, h.LimitResponse} {
		if r != nil && r.Kind == ResponseSite {
			add(r.SiteID)
		}
	}
	if h.Honeypot != nil && h.Honeypot.Response == HoneypotSite {
		add(h.Honeypot.SiteID)
	}
	return out
}

func containsKind(list []Kind, k Kind) bool {
	for _, x := range list {
		if x == k {
			return true
		}
	}
	return false
}

// Modes of the instance setting (ResponseSettings.Mode).
const (
	// ResponseModeFleet uses the fleet default while this instance holds one (a managed instance), else Responses.
	ResponseModeFleet = "fleet"
	// ResponseModeOwn always uses Responses.
	ResponseModeOwn = "own"
)

// ResponseSettings are the instance setting of the answers (kv blocking.responses). On a fleet controller (and a
// standalone instance) Responses are also the fleet default the controller shares.
type ResponseSettings struct {
	Mode string `json:"mode"`
	Responses
}

// DefaultResponseSettings are the settings until an admin saves others: the fleet default when there is one, else
// DefaultResponses.
func DefaultResponseSettings() ResponseSettings {
	return ResponseSettings{Mode: ResponseModeFleet, Responses: DefaultResponses()}
}

// Normalize fills the defaults (mode own) and validates the settings; sites are given by ID.
func (s *ResponseSettings) Normalize() error {
	switch s.Mode {
	case "":
		s.Mode = ResponseModeOwn
	case ResponseModeOwn, ResponseModeFleet:
	default:
		return invalid("mode", "must be own or fleet")
	}
	return s.Responses.Normalize(false)
}

// ResponseUses names where the state answers with the site siteID: hosts with that block or limit response,
// honeypots answering with it, the instance setting (in use or stored). Empty when nothing uses it.
func ResponseUses(st State, siteID string) []string {
	var out []string
	for _, h := range st.Hosts {
		name := h.Name
		if name == "" && len(h.Domains) > 0 {
			name = h.Domains[0]
		}
		if h.BlockResponse != nil && h.BlockResponse.Kind == ResponseSite && h.BlockResponse.SiteID == siteID {
			out = append(out, fmt.Sprintf("host %q (block response)", name))
		}
		if h.LimitResponse != nil && h.LimitResponse.Kind == ResponseSite && h.LimitResponse.SiteID == siteID {
			out = append(out, fmt.Sprintf("host %q (limit response)", name))
		}
		if h.Honeypot != nil && h.Honeypot.Response == HoneypotSite && h.Honeypot.SiteID == siteID {
			out = append(out, fmt.Sprintf("honeypot %q", name))
		}
	}
	for _, rs := range []Responses{st.OwnResponses, st.Responses} {
		if rs.Blocked.Kind == ResponseSite && rs.Blocked.SiteID == siteID {
			if w := "this instance's block response (Blocked IPs → Settings)"; !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
		if rs.Limited.Kind == ResponseSite && rs.Limited.SiteID == siteID {
			if w := "this instance's limit response (Blocked IPs → Settings)"; !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
	}
	return out
}
