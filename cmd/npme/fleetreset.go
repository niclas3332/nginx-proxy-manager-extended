package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

// fleetReset is "npme fleet-reset": it returns the instance to "no fleet" (role off), so an npme version without the
// fleet can back up and restore this database again. It revokes every fleet token and the tokens created through
// them, drops every fleet_* table (fleet_goose_db_version included) and deletes the fleet.* kv keys. It works while
// npme runs (a second process, like reset-admin) and while it is stopped. While npme runs it keeps the SSH identity
// (fleet.identity, held in memory by the running npme) and asks for a restart; when stopped it deletes the identity
// too (the next start of a fleet build creates a new one).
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
	if err := repo.Reset(ctx, running); err != nil {
		return fmt.Errorf("reset the fleet (%d fleet token(s) were revoked): %w", revoked, err)
	}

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
	}); err != nil {
		return fmt.Errorf("the reset is done, but the audit entry could not be stored: %w", err)
	}
	return nil
}
