package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// fleetReset is "npme fleet-reset": it returns the instance to "no fleet" (role off), so an npme version without the
// fleet can back up and restore this database again. It revokes every fleet token and the tokens created through
// them, drops every fleet_* table (fleet_goose_db_version included) and deletes the fleet.* kv keys. It works while
// npme runs (a second process, like reset-admin) and while it is stopped. While npme runs it keeps the SSH identity
// (fleet.identity, held in memory by the running npme) and asks for a restart; when stopped it deletes the identity
// too (the next start of a fleet build creates a new one). The fleet allow list (controller) or its copy (managed
// instance) moves into the local scanner allow list first (up to 100 entries, the rest is dropped and listed). The
// blocking rules copy (a fleet.* key) goes with the reset and the scanner rule overrides are deleted: the local
// settings were never changed, so nothing is merged.
func fleetReset(ctx context.Context, getenv func(string) string, args []string, out io.Writer) error {
	if len(args) > 0 {
		return fmt.Errorf("unknown argument %q (usage: npme fleet-reset)", args[0])
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	st, err := openInstance(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	// Holding the lock while npme is stopped also keeps npme from starting during the reset.
	lock, lerr := backup.Lock(cfg.DataDir)
	switch {
	case lerr == nil:
		defer lock.Release()
	case errors.Is(lerr, backup.ErrLocked), errors.Is(lerr, backup.ErrLockUnsupported):
	default:
		return lerr
	}
	running := lerr != nil // running, or unknown (no file locks): keep the identity a running npme holds

	repo := fleetstore.NewRepo(st, time.Now)
	role, err := repo.Role(ctx)
	if err != nil {
		return err
	}
	tables, err := fleetstore.FleetTables(ctx, st)
	if err != nil {
		return err
	}
	revoked, err := authz.NewTokens(st, time.Now).RevokeAllFleet(ctx)
	if err != nil {
		return fmt.Errorf("revoke the fleet tokens: %w", err)
	}
	// fleet-reset is the way out: a fleet allow list that cannot be read is reported and the reset goes on
	var dropped, droppedHosts []string
	var res mergeResult
	lists, allowErr := fleet.AllowAtStart(ctx, repo)
	allow := lists.CIDRs
	if allowErr == nil {
		dropped, allowErr = fleet.KeepAllow(ctx, allow, mergeAllowDirect(st, &res), slog.New(slog.DiscardHandler))
	}
	if allowErr == nil {
		droppedHosts, allowErr = fleet.KeepAllowHosts(ctx, lists.Hosts, mergeHostsDirect(st), slog.New(slog.DiscardHandler))
	}
	if err := repo.Reset(ctx, running); err != nil {
		return fmt.Errorf("reset the fleet (%d fleet token(s) were revoked): %w", revoked, err)
	}
	overridesErr := scanner.DeleteRuleOverrides(ctx, st)

	lines := []string{fmt.Sprintf("Fleet role was %s; it is off now.", role)}
	if len(tables) > 0 {
		lines = append(lines, "Dropped the tables "+strings.Join(tables, ", ")+".")
	} else {
		lines = append(lines, "There were no fleet tables.")
	}
	if running {
		lines = append(lines, "Deleted the fleet settings (kv keys fleet.*); the SSH identity was kept because npme is running.")
	} else {
		lines = append(lines, "Deleted the fleet settings and the SSH identity (kv keys fleet.*).")
	}
	lines = append(lines, fmt.Sprintf("Revoked %d fleet token(s) and the tokens created through them.", revoked))
	switch {
	case allowErr != nil:
		lines = append(lines, fmt.Sprintf("The fleet allow list could not be moved into this instance's scanner allow list (%v); its entries no longer apply.",
			allowErr))
	case len(allow)+len(lists.Hosts) > 0:
		lines = append(lines, fmt.Sprintf("Kept %d entries of the fleet allow list in this instance's scanner allow list (%d new, %d were there already).",
			res.added+res.present, res.added, res.present))
		if len(dropped) > 0 {
			lines = append(lines, fmt.Sprintf("Dropped %d entries (the allow list holds at most %d): %s.", len(dropped), scanner.MaxAllowCIDRs,
				strings.Join(dropped, ", ")))
		}
		if len(droppedHosts) > 0 {
			lines = append(lines, fmt.Sprintf("Dropped %d hostname entries (the allow list holds at most %d): %s.", len(droppedHosts),
				scanner.MaxAllowHosts, strings.Join(droppedHosts, ", ")))
		}
		if running && res.added > 0 {
			lines = append(lines, "Do not change the scanner allow list or settings before the restart: the running npme would overwrite the kept entries.")
		}
	}
	if overridesErr != nil {
		lines = append(lines, fmt.Sprintf("The scanner rule overrides could not be deleted (%v); they apply only while shared blocking rules are held.",
			overridesErr))
	}
	switch role {
	case "controller":
		lines = append(lines, "The managed instances still list this controller: press Remove controller on each of them.")
	case "managed":
		lines = append(lines, "The controller still lists this instance: remove it on the controller's Fleet page.")
	}
	if running {
		lines = append(lines, "npme is running: restart it now (docker restart <container>), so it closes its fleet connections.")
	}
	if _, err := fmt.Fprintln(out, strings.Join(lines, "\n")); err != nil {
		return err
	}
	actor := authz.Principal{Kind: authz.PrincipalSystem, Label: "npme fleet-reset"}
	if err := audit.NewLogger(st, time.Now).Record(ctx, actor, "local", "fleet.reset", "fleet", "", map[string]any{
		"role": role, "tables_dropped": tables, "revoked_tokens": revoked, "identity_kept": running,
		"allow_kept": res.added + res.present, "allow_dropped": len(dropped),
	}); err != nil {
		return fmt.Errorf("the reset is done, but the audit entry could not be stored: %w", err)
	}
	return nil
}

// mergeResult counts what mergeAllowDirect did: entries added and entries that were already in allow_cidrs.
type mergeResult struct{ added, present int }

// mergeHostsDirect is fleet.KeepAllowHosts's merge without a running scanner: it adds the hostnames to the stored
// allow_hosts up to 20 and returns the rest.
func mergeHostsDirect(st *store.Store) func(ctx context.Context, names []string) ([]string, error) {
	return func(ctx context.Context, names []string) ([]string, error) {
		set, invalid, err := scanner.LoadSettings(ctx, st)
		if err != nil {
			return nil, err
		}
		if invalid {
			return nil, errors.New("the stored scanner settings cannot be read")
		}
		out, dropped := scanner.MergeHostsInto(set.AllowHosts, names)
		if len(out) != len(set.AllowHosts) {
			set.AllowHosts = out
			if err := scanner.SaveSettings(ctx, st, set); err != nil {
				return nil, err
			}
		}
		return dropped, nil
	}
}

// mergeAllowDirect is fleet.KeepAllow's merge without a running scanner: it adds the entries to the stored allow_cidrs
// (scanner.LoadSettings/SaveSettings) up to 100 and returns the rest; *res counts them. Unreadable stored settings are
// an error (saving would replace them with the defaults).
func mergeAllowDirect(st *store.Store, res *mergeResult) func(ctx context.Context, cidrs []string) ([]string, error) {
	return func(ctx context.Context, cidrs []string) ([]string, error) {
		set, invalid, err := scanner.LoadSettings(ctx, st)
		if err != nil {
			return nil, err
		}
		if invalid {
			return nil, errors.New("the stored scanner settings cannot be read")
		}
		var dropped []string
		n, present := 0, 0
		for _, c := range cidrs {
			switch {
			case slices.Contains(set.AllowCIDRs, c):
				present++
			case len(set.AllowCIDRs) >= scanner.MaxAllowCIDRs:
				dropped = append(dropped, c)
			default:
				set.AllowCIDRs = append(set.AllowCIDRs, c)
				n++
			}
		}
		if n > 0 {
			if err := scanner.SaveSettings(ctx, st, set); err != nil {
				return nil, err
			}
		}
		*res = mergeResult{added: n, present: present}
		return dropped, nil
	}
}
