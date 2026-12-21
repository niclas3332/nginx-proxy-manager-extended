package fleet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"unicode"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

const (
	headerRequest = "X-NPME-Request"
	headerActor   = "X-NPME-Fleet-Actor"
	headerScopes  = "X-NPME-Fleet-Scopes"
	// headerSession marks a request whose controller user is logged in with a session (Caller.Session); the instance
	// sets Principal.ControllerSession from it.
	headerSession = "X-NPME-Fleet-Session"
	// headerCache marks a cache fetch of the controller: the answer gets an ETag and If-None-Match is honoured.
	headerCache = "X-NPME-Fleet-Cache"
	maxActorLen = 100
	// maxCacheBody is the largest answer to a cache fetch (spec: body cap 8 MiB).
	maxCacheBody = 8 << 20
)

// ControllerHandler serves requests that arrive from the controller over the fleet transport. It drops every
// credential and proxy header the request came with, reads the acting user and scopes from the fleet headers,
// resolves the principal (ControllerSession from X-NPME-Fleet-Session: 1) and routes: /fleet/ to internal, /api/v1/ to apiHandler as an in-process request
// (RemoteAddr "fleet"), everything else 404. A GET with X-NPME-Fleet-Cache (a cache fetch) is buffered: a 200
// answer gets an ETag (SHA-256 of the body, first 32 hex) and is a 304 without body when If-None-Match equals it.
//
// resolve gets the sanitized actor and the known scopes; withPrincipal marks the context as authenticated
// (api.WithInProcessPrincipal; passed in so this package does not import internal/api).
func ControllerHandler(apiHandler, internal http.Handler,
	resolve func(r *http.Request, actor string, scopes []authz.Scope) (authz.Principal, error),
	withPrincipal func(context.Context, authz.Principal) context.Context) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor := cleanActor(r.Header.Get(headerActor))
		scopes := parseScopes(r.Header.Get(headerScopes))
		session := r.Header.Get(headerSession) == "1"
		cacheFetch := r.Header.Get(headerCache) != "" && r.Method == http.MethodGet
		r.Header.Del("Cookie")
		r.Header.Del("Authorization")
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
				r.Header.Del(k)
			}
		}
		r.Header.Del(headerActor)
		r.Header.Del(headerScopes)
		r.Header.Del(headerSession)
		r.Header.Del(headerCache)

		switch {
		case strings.HasPrefix(r.URL.Path, "/fleet/"):
			internal.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), fleetActorKey{}, actor)))
		case strings.HasPrefix(r.URL.Path, "/api/v1/"):
			p, err := resolve(r, actor, scopes)
			if err != nil {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"status":403,"code":"fleet_membership_invalid","detail":"The fleet token is not valid.","hint":"Leave the fleet and pair this instance again."}`))
				return
			}
			p.ControllerSession = session
			r2 := r.WithContext(withPrincipal(r.Context(), p))
			r2.RemoteAddr = "fleet"
			if cacheFetch {
				serveCached(apiHandler, w, r2)
				return
			}
			apiHandler.ServeHTTP(w, r2)
		default:
			http.NotFound(w, r)
		}
	})
}

// serveCached runs h with a buffered answer and sends it with an ETag (see ControllerHandler).
func serveCached(h http.Handler, w http.ResponseWriter, r *http.Request) {
	bw := &bufferWriter{h: w.Header()}
	h.ServeHTTP(bw, r)
	if bw.over {
		for _, k := range []string{"Content-Length", "Content-Encoding", "Etag", "Last-Modified"} {
			w.Header().Del(k)
		}
		writeProblem(w, http.StatusInsufficientStorage, "response_too_large", "The list is larger than 8 MiB.",
			"Delete objects you no longer need, or open the instance's own UI.")
		return
	}
	status := bw.status
	if status == 0 {
		status = http.StatusOK
	}
	if status == http.StatusOK {
		sum := sha256.Sum256(bw.buf.Bytes())
		etag := `"` + hex.EncodeToString(sum[:16]) + `"`
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.Header().Del("Content-Length")
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(bw.buf.Bytes())
}

// bufferWriter keeps an answer in memory up to maxCacheBody bytes; more sets over and drops the rest. Headers go
// straight to the real writer's header map; the status is kept until serveCached writes it.
type bufferWriter struct {
	h      http.Header
	status int
	buf    bytes.Buffer
	over   bool
}

func (b *bufferWriter) Header() http.Header { return b.h }

func (b *bufferWriter) WriteHeader(code int) {
	if b.status == 0 && code >= 200 {
		b.status = code
	}
}

func (b *bufferWriter) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	if b.over {
		return len(p), nil
	}
	if b.buf.Len()+len(p) > maxCacheBody {
		b.over = true
		b.buf.Reset()
		return len(p), nil
	}
	return b.buf.Write(p)
}

type fleetActorKey struct{}

// internalActor is the acting controller user of an internal /fleet/ request (X-NPME-Fleet-Actor, sanitized); "" = none.
func internalActor(ctx context.Context) string {
	a, _ := ctx.Value(fleetActorKey{}).(string)
	return a
}

func cleanActor(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > maxActorLen {
		s = strings.ToValidUTF8(s[:maxActorLen], "")
	}
	return s
}

func parseScopes(h string) []authz.Scope {
	var out []authz.Scope
	for _, part := range strings.Split(h, ",") {
		if s, err := authz.ParseScope(strings.TrimSpace(part)); err == nil {
			out = append(out, s)
		}
	}
	return out
}
