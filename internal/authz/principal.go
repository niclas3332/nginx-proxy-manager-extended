package authz

import (
	"context"
	"slices"
	"time"
)

type PrincipalKind string

const (
	PrincipalSession   PrincipalKind = "session"
	PrincipalToken     PrincipalKind = "token"
	PrincipalAnonymous PrincipalKind = "anonymous"
	// PrincipalSystem is npme itself, for example the npme reset-admin command in the audit log. It has no grants.
	PrincipalSystem PrincipalKind = "system"
	// PrincipalFleet is a controller instance acting on a managed instance: the fleet token's grants cut down to
	// the scopes the acting user has on the controller.
	PrincipalFleet PrincipalKind = "fleet"
)

type Principal struct {
	Kind    PrincipalKind
	UserID  string
	TokenID string
	// RootTokenID is the token at the top of the chain of tokens that created this token (its own ID for a token
	// created by a session). Live-stream slots are counted per root token.
	RootTokenID string
	Label       string
	Grants      []Grant
	// ExpiresAt is the expiry of the token for token principals; nil means no expiry.
	ExpiresAt *time.Time
	// ControllerSession marks a fleet principal whose acting user is logged in on the controller with a session (not
	// an API token or OAuth grant): the controller sends it with the request (fleet header), the instance sets it. Only
	// operations with OpMeta.FleetSession accept it in place of a session of their own.
	ControllerSession bool
}

// SessionPrincipal returns the principal of a logged-in user: full admin.
func SessionPrincipal(userID, label string) Principal {
	return Principal{Kind: PrincipalSession, UserID: userID, Label: label, Grants: fullAdminGrants()}
}

// grantCovers reports whether own grants g for the given scope, kind and id.
func grantCovers(own Grant, scope Scope, kind ResourceKind, id string) bool {
	if own.Scope != scope {
		return false
	}
	if own.Kind == KindAll {
		return true
	}
	return own.Kind == kind && (own.ID == "*" || own.ID == id)
}

func (p Principal) Can(scope Scope, kind ResourceKind, id string) bool {
	for _, g := range p.Grants {
		if grantCovers(g, scope, kind, id) {
			return true
		}
	}
	return false
}

// CanAny reports whether any grant has this scope. Used for list endpoints.
func (p Principal) CanAny(scope Scope) bool {
	for _, g := range p.Grants {
		if g.Scope == scope {
			return true
		}
	}
	return false
}

// FilterIDs returns the ids the principal may access, in the given order.
func (p Principal) FilterIDs(scope Scope, kind ResourceKind, ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if p.Can(scope, kind, id) {
			out = append(out, id)
		}
	}
	return out
}

// Covers reports whether p's grants include g (the subset rule).
func (p Principal) Covers(g Grant) bool {
	for _, own := range p.Grants {
		if grantCovers(own, g.Scope, g.Kind, g.ID) {
			return true
		}
	}
	return false
}

type ctxKey struct{}

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// GlobalScopes returns the scopes p holds on all resources (grants of kind "*"), unique and sorted. Grants limited
// to resources (one host, or every site with ID "*") do not count: they give no rights on other instances of a
// fleet.
func GlobalScopes(p Principal) []Scope {
	var out []Scope
	for _, g := range p.Grants {
		if g.Kind == KindAll {
			out = append(out, g.Scope)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
