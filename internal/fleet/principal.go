package fleet

import (
	"context"
	"errors"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// Membership is the stored link of a managed instance to its controller (kv `fleet.membership`).
type Membership struct {
	ControllerName string    `json:"controller_name"`
	ControllerKey  string    `json:"controller_key"`
	TokenID        string    `json:"token_id"`
	Preset         string    `json:"preset"`
	CreatedAt      time.Time `json:"created_at"`
}

// EffectivePrincipal is the principal for one request from the controller: the grants of the fleet token cut
// down to the scopes the acting user has on the controller. It only removes grants, never adds any: a scope
// the caller does not list is gone, and callers send only scopes they hold on all resources.
func EffectivePrincipal(ctx context.Context, tokens *authz.Tokens, m Membership, actor string, callerScopes []authz.Scope) (authz.Principal, error) {
	if tokens == nil || m.TokenID == "" {
		return authz.Principal{}, errors.New("fleet: no membership token")
	}
	p, err := tokens.PrincipalFor(ctx, m.TokenID, "fleet")
	if err != nil {
		return authz.Principal{}, err
	}
	allowed := make(map[authz.Scope]bool, len(callerScopes))
	for _, s := range callerScopes {
		allowed[s] = true
	}
	kept := make([]authz.Grant, 0, len(p.Grants))
	for _, g := range p.Grants {
		if allowed[g.Scope] {
			kept = append(kept, g)
		}
	}
	p.Grants = kept
	p.Kind = authz.PrincipalFleet
	p.Label = m.ControllerName + " (" + actor + ")"
	return p, nil
}
