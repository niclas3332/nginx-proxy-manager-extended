package adminnet

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"sync/atomic"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Access is the stored access mode of the admin port.
type Access string

const (
	AccessNetwork  Access = "network"  // NPME_ADMIN_ALLOW (default list)
	AccessLoopback Access = "loopback" // 127.0.0.0/8 and ::1 only
	// AccessKey is the kv key of the stored mode.
	AccessKey = "admin.port_access"
)

// Gate decides which clients may use the admin port: the base allowlist in mode network, only loopback addresses
// in mode loopback. The mode can change at any time (Set); the zero mode is network.
type Gate struct {
	base     *Allowlist
	loopback atomic.Bool
}

// NewGate returns a gate in mode network over base.
func NewGate(base *Allowlist) *Gate { return &Gate{base: base} }

// Set changes the mode. Every value other than AccessLoopback means network.
func (g *Gate) Set(a Access) { g.loopback.Store(a == AccessLoopback) }

// Access returns the current mode.
func (g *Gate) Access() Access {
	if g.loopback.Load() {
		return AccessLoopback
	}
	return AccessNetwork
}

// Allowed reports whether addr may use the admin port in the current mode. Loopback addresses are always allowed
// (the Docker health check and npme reset-admin need them).
func (g *Gate) Allowed(addr netip.Addr) bool {
	if g.loopback.Load() {
		return addr.Unmap().WithZone("").IsLoopback()
	}
	return g.base.Allowed(addr)
}

// Middleware calls next for allowed clients and deny (with the mode that denied the request) for all others. Like
// Allowlist.Middleware it only looks at r.RemoteAddr; an unparsable RemoteAddr is denied.
func (g *Gate) Middleware(next http.Handler, deny func(w http.ResponseWriter, r *http.Request, a Access)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := g.Access()
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !g.Allowed(ap.Addr()) {
			deny(w, r, a)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LoadAccess returns the stored mode. A missing key is network. An unknown stored value returns network and an
// error, so a broken value never locks the admin out. A database error returns "" and the error: the caller keeps
// the mode it has.
func LoadAccess(ctx context.Context, s *store.Store) (Access, error) {
	v, ok, err := s.KVGet(ctx, AccessKey)
	if err != nil {
		return "", err
	}
	if !ok {
		return AccessNetwork, nil
	}
	switch a := Access(v); a {
	case AccessNetwork, AccessLoopback:
		return a, nil
	default:
		return AccessNetwork, fmt.Errorf("stored %s %q is not network or loopback; using network", AccessKey, v)
	}
}

// SaveAccess stores the mode. Only network and loopback are accepted.
func SaveAccess(ctx context.Context, s *store.Store, a Access) error {
	if a != AccessNetwork && a != AccessLoopback {
		return fmt.Errorf("invalid admin port access %q (use network or loopback)", a)
	}
	return s.KVSet(ctx, AccessKey, string(a))
}
