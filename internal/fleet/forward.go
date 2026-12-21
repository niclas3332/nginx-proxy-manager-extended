package fleet

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// afterWriteTimeout bounds the list refresh after a proxied write: the answer waits at most this long.
const afterWriteTimeout = 3 * time.Second

// ErrVersionMismatch: a write to an instance whose npme version (major.minor) differs from the controller's.
var ErrVersionMismatch = errors.New("fleet: version mismatch")

// VersionMismatchError names the instance and both versions of a refused write (errors.Is ErrVersionMismatch).
type VersionMismatchError struct {
	Instance, InstanceVersion, ControllerVersion string
}

func (e *VersionMismatchError) Error() string {
	return fmt.Sprintf("fleet: %s runs npme %s, the controller %s", e.Instance, e.InstanceVersion, e.ControllerVersion)
}

// Is reports whether target is ErrVersionMismatch.
func (e *VersionMismatchError) Is(target error) bool { return target == ErrVersionMismatch }

// Hint names the side to update: the instance when it is older, else this controller.
func (e *VersionMismatchError) Hint() string {
	if versionOlder(e.ControllerVersion, e.InstanceVersion) {
		return "Update this controller to " + e.InstanceVersion + "."
	}
	return "Update " + e.Instance + " to " + e.ControllerVersion + "."
}

// versionOlder reports whether a is an older major.minor than b; false when either is not a version.
func versionOlder(a, b string) bool {
	am, an, okA := majorMinorInts(a)
	bm, bn, okB := majorMinorInts(b)
	if !okA || !okB {
		return false
	}
	return am < bm || (am == bm && an < bn)
}

func majorMinorInts(v string) (int, int, bool) {
	mm, ok := majorMinor(v)
	if !ok {
		return 0, 0, false
	}
	a, b, _ := strings.Cut(mm, ".")
	x, err1 := strconv.Atoi(a)
	y, err2 := strconv.Atoi(b)
	return x, y, err1 == nil && err2 == nil
}

// Caller is the controller user a proxied request runs for: its label (the actor the instance shows in its audit
// log) and the scopes it holds on all resources (authz.GlobalScopes). The instance cuts its fleet token down to them.
type Caller struct {
	Actor  string
	Scopes []authz.Scope
	// UploadURL marks the upload of a one-time upload URL, which needs no other credentials: the controller checked
	// its X-NPME-Request header, so the instance gets X-NPME-Request: 1 (its public write needs it). Scopes is empty.
	UploadURL bool
	// Session: the caller is logged in on the controller with a session (not an API token): the instance gets
	// X-NPME-Fleet-Session: 1 and marks its principal (authz.Principal.ControllerSession).
	Session bool
}

// hopHeaders are the hop-by-hop headers (RFC 9110 §7.6.1) a proxy never forwards.
var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// RemoveHopHeaders deletes the hop-by-hop headers of h and the headers its Connection header names.
func RemoveHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for name := range strings.SplitSeq(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

// Forward sends a request of a controller user to the instance over its fleet connection and returns the answer
// (the caller closes its body). req's URL path must start with /api/v1/. The credentials, every X-NPME-* header
// (forged fleet headers included), the forwarding and hop-by-hop headers of req are dropped; the instance gets
// the caller's actor and scopes as fleet headers and runs the request with its fleet token cut down to them. Writes
// (every method but GET and HEAD) to an instance with another major.minor version are refused (*VersionMismatchError).
func (s *Service) Forward(ctx context.Context, instanceID string, caller Caller, req *http.Request) (*http.Response, error) {
	c, err := s.needController(ctx)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(req.URL.Path, "/api/v1/") {
		return nil, errors.New("fleet: only /api/v1/ paths can be forwarded")
	}
	st, compatible, connected, ok := c.Lookup(instanceID)
	if !ok {
		return nil, ErrNotFound
	}
	if !connected {
		return nil, ErrInstanceOffline
	}
	if req.Method != http.MethodGet && req.Method != http.MethodHead && !compatible {
		return nil, &VersionMismatchError{Instance: st.Name, InstanceVersion: st.Version, ControllerVersion: c.o.Version}
	}

	r := req.Clone(ctx)
	h := r.Header
	RemoveHopHeaders(h)
	for k := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-npme-") || strings.HasPrefix(lk, "x-forwarded-") {
			h.Del(k)
		}
	}
	for _, k := range []string{"Cookie", "Authorization", "X-Real-Ip", "Forwarded"} {
		h.Del(k)
	}
	scopes := make([]string, len(caller.Scopes))
	for i, sc := range caller.Scopes {
		scopes[i] = string(sc)
	}
	if caller.UploadURL {
		h.Set(headerRequest, "1")
	}
	h.Set(headerActor, cleanActor(caller.Actor))
	h.Set(headerScopes, strings.Join(scopes, ","))
	if caller.Session {
		h.Set(headerSession, "1")
	}
	r.URL.Scheme, r.URL.Host = "http", "fleet"

	resp, err := c.Do(ctx, instanceID, r)
	if err != nil {
		if errors.Is(err, ErrInstanceOffline) || errors.Is(err, ErrNotFound) || ctx.Err() != nil {
			return nil, err
		}
		// the transport error may carry the URL (with the query): keep only its cause
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		c.o.Log.Debug("fleet: forwarded request failed", "instance", st.Name, "error", err)
		return nil, fmt.Errorf("%w: the request to %s failed", ErrUnreachable, st.Name)
	}
	return resp, nil
}

// AfterWrite marks every live answer of the instance old (the next live call asks it again) and refreshes the
// cached lists of the instance that a successful write on path (an instance path under /api/v1/) changes, so the
// next list call shows the change. It waits at most 3 s.
func (s *Service) AfterWrite(ctx context.Context, instanceID, path string) {
	if s.lc != nil {
		s.lc.invalidate(instanceID)
	}
	if s.o.Controller == nil || s.o.Controller.o.Cache == nil {
		return
	}
	ops := ListsForPath(path)
	if len(ops) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, afterWriteTimeout)
	defer cancel()
	s.o.Controller.o.Cache.Refresh(ctx, instanceID, ops)
}
