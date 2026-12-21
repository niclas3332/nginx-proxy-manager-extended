package nginx

import (
	"net/http"
	"strconv"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// respView is how a server answers a request of a blocked address (the block checks) or a request its DoS limits
// refused (the template blocks "blockret", "pages", "limitresp" and "sitepage" in common.tmpl):
//
//   - close: the block checks return 444; the limits answer 444 (limit_req_status, limit_conn_status).
//   - status: the block checks rewrite to the internal location /.npme-blocked, which returns the status with the
//     built-in page (or an empty body); the limits send their status to the named location @npme_limited
//     (error_page), which keeps the status nginx set.
//   - site: like status, but /.npme-blocked hands its status to /.npme-page-blocked (error_page) and the limits to
//     /.npme-page-limited: both serve the site's file of the requested path, else its index.html, with the status
//     kept. error_page to a URI is an internal redirect that runs the server's rewrite lines again; the page guard at
//     the top of the server ("pageguard") skips them on that pass, so the block result and the requested path stay.
type respView struct {
	Name   string // blocked, limited or honeypot: the site page location /.npme-page-<Name>
	Kind   string // close, status or site; "" = no answer to render (a server without block checks)
	Status int
	Page   string // status with the body page: the built-in page (an nginx string without " $ \); "" = empty body
	Root   string // site: <SitesDir>/<site id>/current
	AppSec bool   // the server checks requests with AppSec: the site page turns it off
	// limited only: Codes are the codes of the server's error_page (the rate limits' status and 503 of the connection
	// limits), Guard is set when they include 503 (another 503 of the host keeps nginx's page: $npme_limited is empty),
	// ReqStatus is limit_req_status when it is not the http default 429.
	Codes     string
	Guard     bool
	ReqStatus int
}

// Return is the line of a block check: close returns 444, the other kinds rewrite to the answer's location.
func (v respView) Return() string {
	if v.Kind == hosts.ResponseClose || v.Kind == "" {
		return "return 444;"
	}
	return "rewrite ^ /.npme-blocked last;"
}

// ErrorTarget is where the limits' error_page sends a refused request.
func (v respView) ErrorTarget() string {
	if v.Kind == hosts.ResponseSite {
		return "/.npme-page-limited"
	}
	return "@npme_limited"
}

// pageStyle is the inline style of the built-in pages (no external assets).
const pageStyle = `body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,sans-serif;background:#f5f5f4;color:#1c1917}main{max-width:32rem;padding:2rem;text-align:center}h1{margin:0 0 .5rem;font-size:1.5rem}p{margin:0;color:#57534e}@media (prefers-color-scheme:dark){body{background:#1c1917;color:#f5f5f4}p{color:#a8a29e}}`

// builtinPage is npme's small page of a status response: blocked names the status code, limited asks to wait (the
// same page serves 429 and 503). It holds no " $ or \ (it is an nginx string).
func builtinPage(status int, limited bool) string {
	title := strconv.Itoa(status)
	if t := http.StatusText(status); t != "" {
		title += " " + t
	}
	h, p := "Access denied", "Requests from your address are blocked."
	if limited {
		title, h, p = "Too many requests", "Too many requests", "Please wait a moment and try again."
	}
	return "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>" +
		"<meta name='robots' content='noindex'><title>" + title + "</title><style>" + pageStyle + "</style></head><body><main><h1>" + h +
		"</h1><p>" + p + "</p></main></body></html>"
}

// fallbackResponse is the answer that replaces a response whose site this instance does not have: status 403 (blocked)
// or 429 (limited) with the built-in page.
func fallbackResponse(limited bool) hosts.Response {
	if limited {
		return hosts.Response{Kind: hosts.ResponseStatus, Status: hosts.DefaultLimitedStatus, Body: hosts.ResponseBodyPage}
	}
	return hosts.Response{Kind: hosts.ResponseStatus, Status: hosts.DefaultBlockedStatus, Body: hosts.ResponseBodyPage}
}

// ResolveResponse returns the response nginx renders for r: r itself when it is valid and its site exists in sites
// (by ID, or by name for a fleet default), else the fallback (status 403 or 429 with the built-in page) and ok false.
// An inherit or zero response is the default (close for blocked, 429 page for limited). The site of the result is
// always given by ID.
func ResolveResponse(r hosts.Response, limited bool, sites map[string]string) (out hosts.Response, ok bool) {
	if r.IsInherit() {
		d := hosts.DefaultResponses()
		if limited {
			return d.Limited, true
		}
		return d.Blocked, true
	}
	c := r
	field := "blocked"
	if limited {
		field = "limited"
	}
	if c.Normalize(field, limited, true) != nil {
		return fallbackResponse(limited), false
	}
	if c.Kind != hosts.ResponseSite {
		return c, true
	}
	if c.SiteID != "" {
		if _, found := sites[c.SiteID]; found {
			return c, true
		}
		return fallbackResponse(limited), false
	}
	for id, name := range sites {
		if name == c.SiteName {
			c.SiteID, c.SiteName = id, ""
			return c, true
		}
	}
	return fallbackResponse(limited), false
}

// respViewOf builds the view of a resolved response.
func (r *renderer) respViewOf(name string, resp hosts.Response, limited bool) respView {
	v := respView{Name: name, Kind: resp.Kind, Status: resp.Status}
	switch resp.Kind {
	case hosts.ResponseStatus:
		if resp.Body != hosts.ResponseBodyEmpty {
			v.Page = builtinPage(resp.Status, limited)
		}
	case hosts.ResponseSite:
		v.Root = r.o.SitesDir + "/" + resp.SiteID + "/current"
		r.pages = true
	}
	return v
}

// blockedView returns the answer of a server's block checks: the host's own block response, else the instance's.
func (r *renderer) blockedView(h *hosts.Host) respView {
	resp := r.st.Responses.Blocked
	if h != nil && h.BlockResponse != nil && !h.BlockResponse.IsInherit() {
		resp = *h.BlockResponse
	}
	resp = r.resolve(resp, false)
	v := r.respViewOf("blocked", resp, false)
	if v.Kind == hosts.ResponseSite {
		r.blockSite = true
	}
	return v
}

// limitedView returns the answer of a server's DoS limits l (nil without a limit): the host's own limit response, else
// the instance's.
func (r *renderer) limitedView(h *hosts.Host, l serverLimits) *respView {
	rate, conn := l.Limited(), l.ConnAddr > 0 || l.UpstreamConn > 0
	if !rate && !conn {
		return nil
	}
	resp := r.st.Responses.Limited
	if h != nil && h.LimitResponse != nil && !h.LimitResponse.IsInherit() {
		resp = *h.LimitResponse
	}
	resp = r.resolve(resp, true)
	v := r.respViewOf("limited", resp, true)
	if v.Kind == hosts.ResponseClose {
		return &v
	}
	var codes []int
	if rate {
		codes = append(codes, resp.Status)
		if resp.Status != hosts.DefaultLimitedStatus {
			v.ReqStatus = resp.Status
		}
	}
	if conn && (len(codes) == 0 || codes[0] != http.StatusServiceUnavailable) {
		codes = append(codes, http.StatusServiceUnavailable)
	}
	for i, c := range codes {
		if i > 0 {
			v.Codes += " "
		}
		v.Codes += strconv.Itoa(c)
		v.Guard = v.Guard || c == http.StatusServiceUnavailable
	}
	return &v
}

// resolve resolves a response against the sites of the state; a site this instance does not have (or no SitesDir to
// serve it from) gives the fallback.
func (r *renderer) resolve(resp hosts.Response, limited bool) hosts.Response {
	out, ok := ResolveResponse(resp, limited, r.st.Sites)
	if ok && out.Kind == hosts.ResponseSite && r.o.SitesDir == "" {
		return fallbackResponse(limited)
	}
	return out
}

// honeypotPage returns the site page of a honeypot host with the response site (nil for the other responses, and a
// site this instance does not have answers 404).
func (r *renderer) honeypotPage(hp *hosts.HoneypotConfig) (*respView, string) {
	if hp.Response != hosts.HoneypotSite {
		return nil, hp.Response
	}
	if _, ok := r.st.Sites[hp.SiteID]; !ok || r.o.SitesDir == "" {
		return nil, hosts.HoneypotNotFound
	}
	v := r.respViewOf("honeypot", hosts.Response{Kind: hosts.ResponseSite, Status: hp.Status, SiteID: hp.SiteID}, false)
	return &v, hp.Response
}
