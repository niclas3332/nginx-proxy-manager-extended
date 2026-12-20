package api

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

const (
	// fleetProxyPattern is the route of the fleet proxy: /api/v1/<rest> on the instance {id}.
	fleetProxyPattern = "/api/v1/fleet/instances/{id}/api/v1/{rest...}"
	fleetProxyPrefix  = "/api/v1/fleet/instances/"
	fleetProxyChunk   = 32 << 10
	proxyCSP          = "default-src 'none'; sandbox"
	// fleetForwardedHeader marks an answer that came from an instance (set by the proxy itself, never copied from
	// the instance: copyAnswerHeaders drops every X-NPME-* header). The web UI ends the session only on a 401
	// without it, so an instance that refuses the controller never logs the user out of the controller.
	fleetForwardedHeader = "X-NPME-Fleet-Forwarded"
)

// proxyTypes are the content types an instance answer keeps (the API's own types); any other type, or none, is sent
// as application/octet-stream attachment.
var proxyTypes = map[string]bool{
	"application/json": true, "application/problem+json": true, "text/event-stream": true, "text/csv": true, "text/plain": true,
}

// copyAnswerHeaders copies the allowed headers of an instance answer to dst: Content-Type (allowed types only),
// Content-Disposition (attachment only), Content-Length, ETag, Last-Modified, Retry-After and Allow. Everything else
// (Set-Cookie, Location, CSP, CORS, HSTS, X-Accel-*, X-NPME-*, WWW-Authenticate, hop-by-hop headers, caching) is
// dropped; the controller's own security headers stay. It reports whether the answer is an event stream.
func copyAnswerHeaders(dst, src http.Header) (sse bool) {
	mt, _, err := mime.ParseMediaType(src.Get("Content-Type"))
	if err == nil && proxyTypes[mt] {
		dst.Set("Content-Type", src.Get("Content-Type"))
		if cd := src.Get("Content-Disposition"); cd != "" {
			if dt, _, err := mime.ParseMediaType(cd); err == nil && dt == "attachment" {
				dst.Set("Content-Disposition", cd)
			}
		}
	} else {
		dst.Set("Content-Type", "application/octet-stream")
		dst.Set("Content-Disposition", "attachment")
	}
	for _, k := range []string{"Content-Length", "ETag", "Last-Modified", "Retry-After", "Allow"} {
		if v := src.Get(k); v != "" {
			dst.Set(k, v)
		}
	}
	dst.Set("Cache-Control", "no-store")
	if err == nil && (mt == "text/event-stream" || mt == "text/csv") {
		dst.Set("X-Accel-Buffering", "no")
	}
	return err == nil && mt == "text/event-stream" && proxyTypes[mt]
}

// fleetProxy forwards a request of a signed-in controller user to an instance of the fleet: the instance runs it
// with its fleet token cut down to the scopes the caller holds on all resources here (authz.GlobalScopes). It is a
// plain handler (any method, any path below the instance's /api/v1/), not a huma operation, so it does its own
// authentication with the same rules as authMiddleware: Bearer token or session cookie, X-NPME-Request on
// cookie requests that are not GET or HEAD. A fleet principal (a controller acting on this instance) cannot use it,
// and no path under the instance's /api/v1/fleet can be reached through it (no chaining, no fleet settings).
//
// The answer of the instance passes through with its status and body (32 KiB chunks with a 30 s write deadline
// each and a flush), but only with the headers copyAnswerHeaders allows; every proxied answer carries
// "Content-Security-Policy: default-src 'none'; sandbox" and nosniff, so a compromised instance cannot run script
// in the controller's origin, and X-NPME-Fleet-Forwarded: 1 (the proxy's own errors never carry it). A redirect passes its status without Location (the API never redirects). An event stream is checked
// every 15 s: when the caller's session or token is gone it ends. A 2xx answer to a write first refreshes the
// cached lists of the instance it changed (at most 3 s). Headers and bodies are never logged.
func fleetProxy(d Deps) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// an instance answer must never run as a page of the controller's origin
		w.Header().Set("Content-Security-Policy", proxyCSP)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		cookie := ""
		if c, err := r.Cookie(sessionCookie); err == nil {
			cookie = c.Value
		}
		authorization := r.Header.Get("Authorization")
		p, sessionID, err := authenticate(r.Context(), d, authorization, cookie, r.RemoteAddr)
		if err != nil {
			d.Log.Error("resolve credentials", "error", err)
			WriteProblem(w, internalError())
			return
		}
		if p.Kind == "" {
			WriteProblem(w, Err(http.StatusUnauthorized, "unauthenticated", "Authentication required.",
				"Send an API token as \"Authorization: Bearer <token>\" or log in to get a session cookie."))
			return
		}
		if sessionID != "" && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(csrfHeader) != "1" {
			WriteProblem(w, Err(http.StatusForbidden, "csrf_header_missing",
				"Requests authenticated by cookie must carry the "+csrfHeader+" header.",
				"Add the header \""+csrfHeader+": 1\" to the request."))
			return
		}
		if p.Kind == authz.PrincipalFleet {
			WriteProblem(w, Err(http.StatusForbidden, "session_required",
				"This operation is only available to a logged-in user.", "Open the instance's own UI; a controller cannot use it."))
			return
		}
		id, rest := r.PathValue("id"), r.PathValue("rest")
		if clean := strings.ToLower(path.Clean("/" + rest)); clean == "/fleet" || strings.HasPrefix(clean, "/fleet/") {
			WriteProblem(w, Err(http.StatusForbidden, "fleet_chain_refused",
				"A controller cannot manage fleet settings of an instance.", "Open the instance's own UI to change its fleet settings."))
			return
		}
		if d.Fleet == nil {
			WriteProblem(w, fleetUnavailable())
			return
		}
		scopes := authz.GlobalScopes(p)
		if len(scopes) == 0 {
			// resource-limited grants give no rights on other instances
			WriteProblem(w, Err(http.StatusForbidden, "missing_scope",
				"Other instances of the fleet need scopes on all resources.",
				"Use a session or a token with grants on all resources (kind \"*\")."))
			return
		}
		escRest, ok := proxyRest(r.URL.EscapedPath())
		if !ok {
			WriteProblem(w, Err(http.StatusNotFound, "not_found", "There is no API endpoint at this path.",
				"Check the path; the API docs at /api/docs list every operation."))
			return
		}

		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		target := "http://fleet/api/v1/" + escRest
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		body := r.Body
		if r.ContentLength == 0 {
			body = http.NoBody
		}
		out, err := http.NewRequestWithContext(ctx, r.Method, target, body)
		if err != nil {
			WriteProblem(w, Err(http.StatusNotFound, "not_found", "There is no API endpoint at this path.",
				"Check the path; the API docs at /api/docs list every operation."))
			return
		}
		if r.ContentLength > 0 {
			out.ContentLength = r.ContentLength
		}
		out.Header = r.Header.Clone()
		resp, err := d.Fleet.Forward(ctx, id, fleet.Caller{Actor: p.Label, Scopes: scopes}, out)
		if err != nil {
			WriteProblem(w, fleetError(ctx, d, err))
			return
		}
		defer resp.Body.Close()
		if isMutating(r.Method) && resp.StatusCode/100 == 2 {
			d.Fleet.AfterWrite(r.Context(), id, "/api/v1/"+escRest)
		}

		sse := copyAnswerHeaders(w.Header(), resp.Header)
		w.Header().Set(fleetForwardedHeader, "1")
		if sse {
			// the caller logged out or its token was revoked: end the stream (cancel closes the instance's body)
			same := proxyRecheck(d, p, authorization, cookie, r.RemoteAddr)
			go func() {
				t := time.NewTicker(liveHeartbeat)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						if !same(ctx) {
							cancel()
							return
						}
					}
				}
			}()
		}
		w.WriteHeader(resp.StatusCode)
		if sse { // an EventSource opens at once, not with the instance's first event
			_ = http.NewResponseController(w).Flush()
		}
		copyFlushing(w, resp)
	})
}

// proxyRest returns the escaped instance path below /api/v1/ of an escaped proxy path (no decoding, so an
// escaped slash stays escaped); ok is false when the path does not have the proxy form literally.
func proxyRest(escaped string) (string, bool) {
	s, ok := strings.CutPrefix(escaped, fleetProxyPrefix)
	if !ok {
		return "", false
	}
	if _, s, ok = strings.Cut(s, "/"); !ok {
		return "", false
	}
	return strings.CutPrefix(s, "api/v1/")
}

// proxyRecheck authenticates the credentials of the request again and reports whether they still belong to p.
func proxyRecheck(d Deps, p authz.Principal, authorization, cookie, remoteAddr string) func(context.Context) bool {
	return func(ctx context.Context) bool {
		q, _, err := authenticate(ctx, d, authorization, cookie, remoteAddr)
		return err == nil && q.Kind != "" && q.Kind == p.Kind && q.UserID == p.UserID && q.TokenID == p.TokenID
	}
}

// copyFlushing copies the answer body in chunks, each with its own write deadline and a flush, so an event stream
// outlives the server's WriteTimeout and reaches the browser at once. It ends at the first read or write error.
func copyFlushing(w http.ResponseWriter, resp *http.Response) {
	rc := http.NewResponseController(w)
	buf := make([]byte, fleetProxyChunk)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout)) // not supported by every writer (tests)
			if _, err := w.Write(buf[:n]); err != nil {
				return
			}
			if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}
