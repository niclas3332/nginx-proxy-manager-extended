package api

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync/atomic"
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
		// a download keeps its file name (attachment only, never inline)
		cd := "attachment"
		if v := src.Get("Content-Disposition"); v != "" {
			if dt, _, err := mime.ParseMediaType(v); err == nil && dt == "attachment" {
				cd = v
			}
		}
		dst.Set("Content-Disposition", cd)
	}
	for _, k := range []string{"Content-Length", "ETag", "Last-Modified", "Retry-After", "Allow"} {
		if v := src.Get(k); v != "" {
			dst.Set(k, v)
		}
	}
	dst.Set("Cache-Control", "no-store")
	dst.Set("X-Accel-Buffering", "no") // the controller's nginx never buffers a proxied answer (backups are up to 8 GiB)
	return err == nil && mt == "text/event-stream" && proxyTypes[mt]
}

// fleetProxy forwards a request of a signed-in controller user to an instance of the fleet: the instance runs it
// with its fleet token cut down to the scopes the caller holds on all resources here (authz.GlobalScopes). It is a
// plain handler (any method, any path below the instance's /api/v1/), not a huma operation, so it does its own
// authentication with the same rules as authMiddleware: Bearer token or session cookie, X-NPME-Request on
// cookie requests that are not GET or HEAD. A caller logged in with a session is forwarded as one (fleet.Caller
// Session), so the few session-only operations marked OpMeta.FleetSession work through it. A fleet principal (a controller acting on this instance) cannot use it,
// and no path under the instance's /api/v1/fleet can be reached through it (no chaining, no fleet settings).
//
// The answer of the instance passes through with its status and body (32 KiB chunks with a 30 s write deadline
// each and a flush), but only with the headers copyAnswerHeaders allows; every proxied answer carries
// "Content-Security-Policy: default-src 'none'; sandbox" and nosniff, so a compromised instance cannot run script
// in the controller's origin, and X-NPME-Fleet-Forwarded: 1 (the proxy's own errors never carry it). A redirect passes its status without Location (the API never redirects). An event stream is checked
// every 15 s: when the caller's session or token is gone it ends. A 2xx answer to a write first refreshes the
// cached lists of the instance it changed (at most 3 s). Headers and bodies are never logged.
//
// A one-time upload URL of an instance (create-site-upload-url or create-app-upload-url run through this proxy)
// works through the proxy like on the instance: POST <proxy>/api/v1/site-uploads or app-uploads with its token
// query needs no other credentials, only X-NPME-Request: 1. It is forwarded without scopes; the instance runs the
// upload as the URL's creator (the controller's fleet token cut down to the creator's scopes) after it checked the
// URL, before it reads the body.
//
// The request body is streamed into the tunnel, never buffered: an upload (proxyBodyLimit) gets the body limit and
// the read/write deadlines of its local handler (archives 256 MiB and 10 min, backups 8 GiB and 60 min, the config
// import 5 MiB and 10 min), every other request 1 MiB; over the limit is 413 body_too_large with the local texts.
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
		// a one-time upload URL needs no other credentials; with credentials it still runs as the URL's creator
		uploadURL := proxyUploadURL(r)
		if p.Kind == "" && !uploadURL {
			WriteProblem(w, Err(http.StatusUnauthorized, "unauthenticated", "Authentication required.",
				"Send an API token as \"Authorization: Bearer <token>\" or log in to get a session cookie."))
			return
		}
		if uploadURL && r.Header.Get(csrfHeader) != "1" {
			WriteProblem(w, Err(http.StatusForbidden, "csrf_header_missing", "This request must carry the "+csrfHeader+" header.",
				"Add the header \""+csrfHeader+": 1\"."))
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
		if len(scopes) == 0 && !uploadURL {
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

		lim := proxyBodyLimit(r.Method, escRest)
		if r.ContentLength > lim.maxBytes {
			WriteProblem(w, Err(http.StatusRequestEntityTooLarge, "body_too_large", lim.detail, lim.hint))
			return
		}
		if lim.deadline > 0 {
			// the upload deadlines of the local handler replace the server's read and write timeouts
			rc := http.NewResponseController(w)
			dl := time.Now().Add(lim.deadline)
			_ = rc.SetReadDeadline(dl) // not supported by every writer (tests)
			_ = rc.SetWriteDeadline(dl)
		}

		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		target := "http://fleet/api/v1/" + escRest
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		var body io.ReadCloser = http.NoBody
		var limited *limitedBody
		if r.ContentLength != 0 {
			// streamed: the transport reads the caller's body while it writes it into the tunnel
			limited = &limitedBody{r: http.MaxBytesReader(w, r.Body, lim.maxBytes)}
			body = limited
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
		// Session: a cookie login (a Bearer token wins over the cookie, so sessionID is empty for tokens).
		caller := fleet.Caller{Actor: p.Label, Scopes: scopes, Session: sessionID != "" && p.Kind == authz.PrincipalSession}
		if uploadURL {
			caller = fleet.Caller{Actor: "one-time upload URL", UploadURL: true}
		}
		resp, err := d.Fleet.Forward(ctx, id, caller, out)
		if err != nil {
			if limited != nil && limited.tooBig.Load() { // a body without Content-Length went over the limit
				WriteProblem(w, Err(http.StatusRequestEntityTooLarge, "body_too_large", lim.detail, lim.hint))
				return
			}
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

// proxyUploadURL reports whether r is an upload through a one-time upload URL of an instance: POST of exactly
// <proxy>/api/v1/site-uploads or <proxy>/api/v1/app-uploads (the escaped path literally) with a token query.
func proxyUploadURL(r *http.Request) bool {
	if r.Method != http.MethodPost || r.URL.Query().Get("token") == "" {
		return false
	}
	rest, ok := proxyRest(r.URL.EscapedPath())
	if !ok {
		return false
	}
	p := "/api/v1/" + rest
	return p == SiteUploadsPath || p == AppUploadsPath
}

// proxyMaxBody is the body limit of a proxied request that is not an upload (the admin server's limit).
const proxyMaxBody = 1 << 20

// proxyBodyLimit returns the body limit of a proxied request to the instance path /api/v1/<escRest>: an upload
// (IsUploadPath, setup/restore excluded) gets the limit and deadlines of its local handler, anything else the 1 MiB
// limit without a deadline. The escaped path decides, as it is what the instance gets: an escape in it is never an
// upload.
func proxyBodyLimit(method, escRest string) uploadLimit {
	p := "/api/v1/" + escRest
	if method == http.MethodPost && !strings.Contains(escRest, "%") && p != SetupRestorePath && path.Clean(p) == p {
		if l, ok := localUpload(p); ok {
			return l
		}
	}
	return uploadLimit{maxBytes: proxyMaxBody, detail: "The request body is larger than 1 MiB.", hint: "Send a smaller request body."}
}

// limitedBody is the caller's body under http.MaxBytesReader; tooBig records that the limit was hit, because the
// transport's error does not carry the cause.
type limitedBody struct {
	r      io.ReadCloser
	tooBig atomic.Bool
}

func (b *limitedBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if mbe := (*http.MaxBytesError)(nil); err != nil && errors.As(err, &mbe) {
		b.tooBig.Store(true)
	}
	return n, err
}

func (b *limitedBody) Close() error { return b.r.Close() }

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
