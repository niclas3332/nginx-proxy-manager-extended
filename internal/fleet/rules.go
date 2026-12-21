package fleet

import (
	"context"
	"errors"
	"fmt"
	"slices"

	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// The blocking rules of the scanner as a fleet share (F6): the controller shares its own rules (scanner Settings
// without the allow fields) by its share choice; a managed instance holds a read-only copy (kv fleet.rules_copy) that
// replaces the rule fields of its own settings (scanner.SetFleetRulesFrom) and may turn single rules off locally
// (scanner rule overrides). The instance's own settings never change, so the fleet reset only drops the copy and the
// overrides (nothing is merged).
const (
	// RulesObject is the object ID of the blocking rules in share choices and copy states (there is only one).
	RulesObject = "rules"
	// RulesName is the name of the blocking rules on the Fleet page.
	RulesName = "Blocking rules"

	rulesCopyKey = "fleet.rules_copy"
)

// SharedRules are the blocking rules of the controller. Hash is keyed like every share hash.
type SharedRules struct {
	Rules scanner.Rules `json:"rules"`
	Hash  string        `json:"hash"`
}

func (r SharedRules) hash(key []byte) string { r.Hash = ""; return hashKeyed(key, r) }

// rulesCopyDoc is kv fleet.rules_copy on a managed instance.
type rulesCopyDoc struct {
	Rules      scanner.Rules `json:"rules"`
	Hash       string        `json:"hash"`
	Controller string        `json:"controller"`
}

// The rules decide what this instance blocks, so an instance takes them only while the fleet token holds
// settings:write on all resources (the right to change the scanner settings here); else it holds no copy.
const (
	rulesRightSkip   = `Rules "` + RulesName + `": ` + noAllowRight
	rulesUnknownSkip = `Rules "` + RulesName + `": The controller's rights on this instance could not be read; trying again at the next sync.`
)

func cloneRules(r scanner.Rules) *scanner.Rules {
	c := r
	c.CustomPatterns = slices.Clone(r.CustomPatterns)
	c.UserAgents.BuiltinOff = slices.Clone(r.UserAgents.BuiltinOff)
	c.UserAgents.BuiltinBan = slices.Clone(r.UserAgents.BuiltinBan)
	c.UserAgents.Custom = slices.Clone(r.UserAgents.Custom)
	return &c
}

// RulesAtStart returns the blocking rules copy and the name of the controller that shares it for the start (before
// scanner.Load): the copy on a managed instance, nil on the other roles and without a copy.
func RulesAtStart(ctx context.Context, repo *fleetstore.Repo) (*scanner.Rules, string, error) {
	role, err := repo.Role(ctx)
	if err != nil || role != RoleManaged {
		return nil, "", err
	}
	var d rulesCopyDoc
	ok, err := repo.GetJSON(ctx, rulesCopyKey, &d)
	if err != nil || !ok {
		return nil, "", err
	}
	return cloneRules(d.Rules), d.Controller, nil
}

// ---- controller ----

// scannerRules returns the controller's blocking rules when their share choice includes the instance; nil when they
// are not shared with it or the source has no rules.
func (s *shareSource) scannerRules(instanceID string, rows map[string]*fleetstore.Share) *SharedRules {
	if s.rules == nil || !SharedWith(rows[RulesObject], KindRules, instanceID) {
		return nil
	}
	sr := &SharedRules{Rules: s.rules()}
	sr.Hash = sr.hash(s.notify.hashKey)
	return sr
}

// ---- managed instance ----

func (a *ShareApplier) readRulesCopy(ctx context.Context) (rulesCopyDoc, bool, error) {
	var d rulesCopyDoc
	ok, err := a.o.Repo.GetJSON(ctx, rulesCopyKey, &d)
	return d, ok, err
}

// applyRules stores the blocking rules copy (with the controller's name) and hands it to the scanner. Invalid rules
// are not applied (the old copy stays); without settings:write the copy is removed; skip is the text for the Fleet page.
func (a *ShareApplier) applyRules(ctx context.Context, sr SharedRules) (skip string, err error) {
	r := *cloneRules(sr.Rules)
	if verr := r.Normalize(); verr != nil {
		return fmt.Sprintf("%s %q: the rules are invalid: %s", skipLabel(KindRules), RulesName, cut(verr.Error(), 200)), nil
	}
	if a.o.CheckRules != nil {
		if cerr := a.o.CheckRules(r); cerr != nil {
			var verr *hosts.ValidationError
			msg := cerr.Error()
			if errors.As(cerr, &verr) {
				msg = verr.Error()
			}
			return fmt.Sprintf("%s %q: the rules are invalid here: %s", skipLabel(KindRules), RulesName, cut(msg, 200)), nil
		}
	}
	allowed, known := a.allowRight(ctx)
	switch {
	case !known:
		return rulesUnknownSkip, nil
	case !allowed:
		if err := a.dropRulesCopy(ctx); err != nil {
			return "", err
		}
		return rulesRightSkip, nil
	}
	a.stateMu.Lock()
	nameFn := a.ctrlName
	a.stateMu.Unlock()
	name := ""
	if nameFn != nil {
		name = nameFn()
	}
	d := rulesCopyDoc{Rules: r, Hash: sr.Hash, Controller: name}
	if err := a.o.Repo.PutJSON(ctx, rulesCopyKey, d); err != nil {
		return "", err
	}
	a.setRulesMem(&d)
	return "", nil
}

// dropRulesCopy removes the blocking rules copy when there is one (stored or in memory).
func (a *ShareApplier) dropRulesCopy(ctx context.Context) error {
	_, ok, err := a.readRulesCopy(ctx)
	if err != nil {
		return err
	}
	a.rulesMu.Lock()
	held := a.rulesCopy != nil
	a.rulesMu.Unlock()
	if !ok && !held {
		return nil
	}
	return a.deleteRules(ctx)
}

// deleteRules removes the blocking rules copy (the controller no longer shares it with this instance); the instance's
// own rules apply again. The overrides stay stored (they apply only while a copy is held).
func (a *ShareApplier) deleteRules(ctx context.Context) error {
	if err := a.o.Repo.DeleteKey(ctx, rulesCopyKey); err != nil {
		return err
	}
	a.setRulesMem(nil)
	return nil
}

// recheckRules removes the blocking rules copy when the fleet token no longer holds settings:write (new rights, or a
// start after the token changed); the skip text names the reason until the next apply. Callers hold the member's opMu.
func (a *ShareApplier) recheckRules(ctx context.Context) {
	a.rulesMu.Lock()
	held := a.rulesCopy != nil
	a.rulesMu.Unlock()
	if !held {
		return
	}
	if ok, known := a.allowRight(ctx); ok || !known {
		return
	}
	if err := a.dropRulesCopy(ctx); err != nil {
		a.o.Log.Error("fleet: remove the blocking rules copy after a rights change", "error", err)
		return
	}
	a.o.Log.Info("fleet: the blocking rules copy was removed; the controller's rights on this instance do not include settings:write")
	a.stateMu.Lock()
	if !slices.Contains(a.skipped, rulesRightSkip) {
		a.skipped = append(slices.Clone(a.skipped), rulesRightSkip)
	}
	a.stateMu.Unlock()
}

// setRulesMem keeps d in memory and hands its rules to the Rules hook (nil when d is nil). Callers hold the member's
// opMu (Apply through putShares, removal), so the hook calls keep their order.
func (a *ShareApplier) setRulesMem(d *rulesCopyDoc) {
	a.rulesMu.Lock()
	a.rulesCopy = d
	a.rulesMu.Unlock()
	if a.o.Rules == nil {
		return
	}
	if d == nil {
		a.o.Rules(nil, "")
		return
	}
	a.o.Rules(cloneRules(d.Rules), d.Controller)
}

// loadRules reads the copy into memory without calling the hook (the server applied it at start with RulesAtStart).
func (a *ShareApplier) loadRules(ctx context.Context) error {
	d, ok, err := a.readRulesCopy(ctx)
	if err != nil {
		return err
	}
	a.rulesMu.Lock()
	defer a.rulesMu.Unlock()
	if ok {
		a.rulesCopy = &d
	} else {
		a.rulesCopy = nil
	}
	return nil
}

// resetRules runs after a fleet reset (Repo.Reset deleted kv fleet.rules_copy): the scanner goes back to this
// instance's own rules and the rule overrides are deleted. An error deleting the overrides is logged; they apply only
// while a copy is held, so the reset goes on.
func (a *ShareApplier) resetRules(ctx context.Context) {
	a.setRulesMem(nil)
	if a.o.ClearRuleOverrides == nil {
		return
	}
	if err := a.o.ClearRuleOverrides(ctx); err != nil {
		a.o.Log.Error("fleet: delete the scanner rule overrides after the fleet reset", "error", err)
	}
}
