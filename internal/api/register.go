package api

import (
	"context"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

const metaKey = "npme"

// OpMeta is the access rule of one operation, enforced by the middleware.
type OpMeta struct {
	Scope       authz.Scope // required scope; empty means any authenticated principal
	Public      bool        // no authentication needed
	SessionOnly bool        // API tokens are rejected
	// FleetSession: a SessionOnly operation that a fleet controller may run for a user logged in on the controller
	// with a session (authz.Principal.ControllerSession); other fleet principals are still rejected. Its scope still
	// applies, cut down to what the instance allows the controller. Pairing steps (TOTP enroll, passkey registration,
	// OIDC link, OAuth consent, push subscription) and logout never get it.
	FleetSession bool
}

// Register adds an operation with its access rule.
func Register[I, O any](h huma.API, op huma.Operation, meta OpMeta, handler func(context.Context, *I) (*O, error)) {
	if op.Metadata == nil {
		op.Metadata = map[string]any{}
	}
	op.Metadata[metaKey] = meta
	switch {
	case meta.Public:
		op.Security = []map[string][]string{}
	case meta.SessionOnly:
		op.Security = []map[string][]string{{"session": {}}}
	default:
		op.Security = []map[string][]string{{"bearer": {}}, {"session": {}}}
	}
	huma.Register(h, op, handler)
}

// MetaOf returns the OpMeta that Register stored on op, or the zero OpMeta.
func MetaOf(op *huma.Operation) OpMeta {
	if op == nil {
		return OpMeta{}
	}
	m, _ := op.Metadata[metaKey].(OpMeta)
	return m
}
