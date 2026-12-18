package api

import (
	"context"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
)

type adminRequestKey struct{}

// WithAdminRequest marks a request that arrived through the admin host (admin socket). host is the admin domain
// (the WebAuthn RP ID), origin the browser origin ("https://<host[:port]>"). Only the admin socket chain of the
// server sets it; the admin port never does.
func WithAdminRequest(ctx context.Context, host, origin string) context.Context {
	return context.WithValue(ctx, adminRequestKey{}, auth.RP{ID: host, Origin: origin})
}

// adminRequestFrom returns the relying party of a request that came through the admin host.
func adminRequestFrom(ctx context.Context) (auth.RP, bool) {
	rp, ok := ctx.Value(adminRequestKey{}).(auth.RP)
	return rp, ok && rp.ID != ""
}

// AdminOrigin returns the browser origin ("https://<host[:port]>") of a request through the admin host.
func AdminOrigin(ctx context.Context) (string, bool) {
	rp, ok := adminRequestFrom(ctx)
	return rp.Origin, ok && rp.Origin != ""
}
