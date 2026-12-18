package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/server"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// restoreCommand is the npme restore command for a stopped container (F18).
const restoreCommand = "docker run --rm --volumes-from <container> --user <owner of /data> -e NPME_MASTER_KEY_FILE=… <image> restore <file> --yes"

// lockedHint is the answer of npme restore while npme serve holds <data>/npme.lock.
const lockedHint = "npme is running: restore from the web UI (Backups → Restore), or stop the container and run: " + restoreCommand

// serveLoop runs apply (a pending restore) and then run until run returns something other than server.ErrRestart or
// ctx ends (Ruling 9: a UI restore restarts npme in the same process). An apply error ends the loop: apply returns
// one only when npme must not serve.
func serveLoop(ctx context.Context, run func(context.Context) error, apply func(context.Context) error) error {
	for {
		if err := apply(ctx); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		err := run(ctx)
		if !errors.Is(err, server.ErrRestart) {
			return err
		}
		if ctx.Err() != nil {
			return nil // stopped while restarting: the restore is applied at the next start
		}
	}
}

// applyRestore runs a pending restore before the server starts (also after a crash: Ruling 9). Without pending.json
// it only removes leftover stages. A failure is logged and npme serves the old data, unless the restore stopped
// halfway before its commit (the site files may be swapped, pending.json stays): then npme must not serve, because
// the sites service would delete restored site versions the old database does not know. After the commit the
// configuration is complete; the rest finishes at the next start.
func applyRestore(ctx context.Context, e *backup.Engine, log *slog.Logger) error {
	applied, err := e.ApplyPending(ctx, restoreAudit(log))
	switch {
	case err == nil:
		return nil // ApplyPending logs "restore applied"
	case ctx.Err() != nil:
		return nil // stopping; pending.json stays for the next start
	case applied:
		log.Warn("the configuration is restored; the rest of the restore finishes at the next start", "error", err)
		return nil
	case errors.Is(err, backup.ErrDatabaseUnreachable):
		return fmt.Errorf("database not reachable; nothing was changed; npme retries at the next start (%w)", err)
	case e.HasPending():
		return fmt.Errorf("a restore stopped halfway (%w): the site files may already be the restored ones while the database "+
			"is not, so npme does not serve. Finish the restore: stop the container and run: %s (with <file> = the same backup; "+
			"it finishes this restore first). Do not delete restore/pending.json in the data folder by hand: the site files "+
			"from before the restore would be lost", err, restoreCommand)
	default:
		log.Error("restore failed; npme runs with the data it had before", "error", err)
		return nil
	}
}

// restoreAudit returns the audit callback of ApplyPending: it records backup.restored for the person who confirmed
// the restore (pending.json).
func restoreAudit(log *slog.Logger) func(context.Context, *store.Store, backup.Pending, backup.Result) {
	return func(ctx context.Context, st *store.Store, p backup.Pending, r backup.Result) {
		auditRestore(ctx, st, p, r, log)
	}
}

func auditRestore(ctx context.Context, st *store.Store, p backup.Pending, r backup.Result, log *slog.Logger) {
	actor := authz.Principal{Kind: authz.PrincipalKind(p.ActorKind), Label: p.ActorLabel}
	if actor.Kind == authz.PrincipalToken {
		actor.TokenID = p.ActorID
	} else {
		actor.UserID = p.ActorID
	}
	details := map[string]any{"name": p.Backup, "status": r.Status, "pre_restore": r.PreRestore,
		"include_analytics": r.IncludeAnalytics, "error": r.Error}
	if len(r.AppsMovedAside) > 0 {
		moved := make([]map[string]string, 0, len(r.AppsMovedAside))
		for _, a := range r.AppsMovedAside {
			moved = append(moved, map[string]string{"id": a.ID, "name": a.Name, "path": a.Path})
		}
		details["apps_moved_aside"] = moved
	}
	if r.Status != "failed" {
		details["admin_port"] = string(adminnet.AccessNetwork) // F12
	}
	if err := audit.NewLogger(st, time.Now).Record(ctx, actor, p.IP, "backup.restored", "backup", p.Backup, details); err != nil {
		log.Warn("restore: store the audit entry", "error", err)
	}
}

// cliLog is the logger of npme backup and npme restore: warnings and errors on stderr.
func cliLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

// openInstance opens the config database of an existing npme instance and checks the master key against it.
func openInstance(ctx context.Context, cfg config.Config) (*store.Store, error) {
	key, err := secretbox.LoadMasterKey(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.DBDriver == config.DriverSQLite {
		// store.Open would create a new, empty database: a wrong NPME_DATA_DIR must fail instead.
		if _, err := os.Stat(store.SQLitePath(cfg.DBDSN)); err != nil {
			return nil, fmt.Errorf("no npme database (check NPME_DATA_DIR and NPME_DB_DSN): %w", err)
		}
	}
	st, err := store.Open(ctx, cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		return nil, err
	}
	box, err := secretbox.New(key)
	if err == nil {
		if _, ok, kerr := st.KVGet(ctx, secretbox.CheckKey); kerr != nil {
			err = kerr
		} else if !ok {
			err = errors.New("this database was never used by npme (check NPME_DATA_DIR and NPME_DB_DSN)")
		} else if verr := secretbox.VerifyOrInit(ctx, st, box); verr != nil {
			err = fmt.Errorf("verify master key: %w", verr)
		}
	}
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

func mib(n int64) string { return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20)) }

// backupCmd is "npme backup [--analytics]" (Ruling 10): a manual backup while npme serve runs. It only reads the
// databases and prints the file name.
func backupCmd(ctx context.Context, getenv func(string) string, args []string, out io.Writer) error {
	withAnalytics, withApps := false, false
	for _, a := range args {
		switch a {
		case "--analytics", "-analytics":
			withAnalytics = true
		case "--apps", "-apps":
			withApps = true
		default:
			return fmt.Errorf("unknown argument %q (usage: npme backup [--analytics] [--apps])", a)
		}
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	if withAnalytics && !cfg.Analytics {
		return errors.New("NPME_ANALYTICS=off: there is no analytics database to back up")
	}
	st, err := openInstance(ctx, cfg)
	if err != nil {
		return err
	}
	_ = st.Close()
	e, err := server.BackupEngine(cfg, cliLog())
	if err != nil {
		return err
	}
	if withApps {
		var reason string
		if e.Apps, reason = server.BackupAppFiles(cfg, cliLog()); e.Apps == nil {
			fmt.Fprintf(out, "Note: the app files are not included: %s\n", reason)
		}
	}
	info, err := e.Create(ctx, backup.CreateOptions{Kind: "manual", IncludeAnalytics: withAnalytics, IncludeApps: withApps})
	if errors.Is(err, backup.ErrStorageFull) {
		return fmt.Errorf("not enough free disk space in %s (a backup needs its estimated size plus 256 MiB)", e.Paths.BackupDir)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Backup created: %s (%s) in %s\n", info.Name, mib(info.SizeBytes), e.Paths.BackupDir)
	return err
}

// restoreCmd is "npme restore <name|path> [--analytics] [--yes]" (Ruling 10): it needs npme stopped (it holds
// <data>/npme.lock), shows the summary, asks on a terminal (else --yes), makes a pre_restore backup and applies the
// restore.
func restoreCmd(ctx context.Context, getenv func(string) string, args []string, in io.Reader, out io.Writer, isTTY bool) error {
	const usage = "usage: npme restore <name|path> [--analytics] [--yes]"
	var src string
	withAnalytics, yes := false, false
	for _, a := range args {
		switch a {
		case "--analytics", "-analytics":
			withAnalytics = true
		case "--yes", "-yes":
			yes = true
		default:
			if strings.HasPrefix(a, "-") || src != "" {
				return fmt.Errorf("unknown argument %q (%s)", a, usage)
			}
			src = a
		}
	}
	if src == "" {
		return errors.New(usage)
	}
	if !yes && !isTTY {
		return errors.New("there is no terminal to confirm the restore (docker exec without -it): use --yes")
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	if withAnalytics && !cfg.Analytics {
		return errors.New("NPME_ANALYTICS=off: analytics cannot be restored")
	}
	lock, err := backup.Lock(cfg.DataDir)
	switch {
	case errors.Is(err, backup.ErrLocked):
		return errors.New(lockedHint)
	case errors.Is(err, backup.ErrLockUnsupported):
		if _, err := fmt.Fprintln(out, "File locks are not supported here: make sure npme is stopped."); err != nil {
			return err
		}
		if !yes {
			return errors.New("npme cannot check whether it is running: stop npme, then use --yes")
		}
	case err != nil:
		return err
	}
	defer lock.Release()

	st, err := openInstance(ctx, cfg)
	if err != nil {
		return err
	}
	_ = st.Close()
	log := cliLog()
	e, err := server.BackupEngine(cfg, log)
	if err != nil {
		return err
	}
	// A restore confirmed in the web UI that npme could not finish yet goes first, as at the next start.
	if e.HasPending() {
		if _, err := fmt.Fprintln(out, "Finishing an earlier restore first."); err != nil {
			return err
		}
	}
	if _, err := e.ApplyPending(ctx, restoreAudit(log)); err != nil {
		return fmt.Errorf("finish the earlier restore: %w", err)
	}

	name := src
	if _, err := e.Path(src); err != nil {
		if name, err = filepath.Abs(src); err != nil {
			return err
		}
	}
	stage, err := e.Prepare(ctx, name)
	switch {
	case errors.Is(err, backup.ErrNotFound):
		return fmt.Errorf("no backup %q (give a name in %s or a file path)", src, e.Paths.BackupDir)
	case errors.Is(err, backup.ErrKeyMismatch):
		return errors.New("the master key does not open this backup: use the master key of the instance that made it")
	case errors.Is(err, backup.ErrStorageFull):
		return fmt.Errorf("not enough free disk space in %s for the restore", cfg.DataDir)
	case err != nil:
		return err
	}
	keep := false
	defer func() {
		if !keep {
			_ = e.DiscardStage(stage)
		}
	}()
	sum := stage.Summary
	live, err := store.Open(ctx, cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		return err
	}
	sum.AppsMovedAside, err = e.AppsNotInBackup(ctx, live, stage)
	_ = live.Close()
	if err != nil {
		return err
	}
	if withAnalytics && !sum.HasAnalytics {
		return errors.New("this backup has no analytics data: restore it without --analytics")
	}
	if err := printSummary(out, filepath.Base(name), sum, withAnalytics); err != nil {
		return err
	}
	if !yes {
		if _, err := fmt.Fprint(out, `Type "restore" to continue: `); err != nil {
			return err
		}
		line, _ := bufio.NewReader(in).ReadString('\n')
		if strings.TrimSpace(line) != "restore" {
			return errors.New("cancelled: nothing was changed")
		}
	}

	pre, err := e.Create(ctx, backup.CreateOptions{Kind: "pre_restore", IncludeAnalytics: withAnalytics})
	if errors.Is(err, backup.ErrStorageFull) {
		return fmt.Errorf("the safety backup needs more free disk space in %s: nothing was changed", e.Paths.BackupDir)
	}
	if err != nil {
		return fmt.Errorf("the safety backup failed, nothing was changed: %w", err)
	}
	if _, err := fmt.Fprintf(out, "Safety backup of the current state: %s\n", pre.Name); err != nil {
		return err
	}
	actor := authz.Principal{Kind: authz.PrincipalSystem, Label: "npme restore"}
	if st, err := store.Open(ctx, cfg.DBDriver, cfg.DBDSN); err == nil {
		if err := audit.NewLogger(st, time.Now).Record(ctx, actor, "local", "backup.created", "backup", pre.Name, map[string]any{
			"name": pre.Name, "kind": pre.Kind, "size_bytes": pre.SizeBytes, "include_analytics": pre.IncludesAnalytics}); err != nil {
			log.Warn("restore: store the audit entry", "error", err)
		}
		_ = st.Close()
	}
	if err := e.WritePending(backup.Pending{StageID: stage.ID, Backup: filepath.Base(name), PreRestore: pre.Name,
		IncludeAnalytics: withAnalytics, ActorKind: string(actor.Kind), ActorLabel: actor.Label, IP: "local",
		RequestedAt: time.Now().UTC()}); err != nil {
		return fmt.Errorf("could not start the restore, nothing was changed: %w", err)
	}
	keep = true // pending.json points at the stage: ApplyPending removes it
	var res backup.Result
	_, err = e.ApplyPending(ctx, func(ctx context.Context, st *store.Store, p backup.Pending, r backup.Result) {
		res = r
		auditRestore(ctx, st, p, r, log)
	})
	if err != nil {
		if e.HasPending() {
			return fmt.Errorf("the restore is not finished (%w): run npme restore again or start npme, which finishes it", err)
		}
		return fmt.Errorf("the restore failed, the data is as before: %w", err)
	}
	if err := printMovedApps(out, res.AppsMovedAside); err != nil {
		return err
	}
	if res.Status == "partial" {
		_, err = fmt.Fprintf(out, "The configuration was restored from %s, but analytics failed: %s\nRun the restore again to retry analytics.\n",
			filepath.Base(name), res.Error)
		return err
	}
	_, err = fmt.Fprintf(out, "Backup %s restored. Port 8081 accepts NPME_ADMIN_ALLOW again; everybody logs in again. Start npme.\n",
		filepath.Base(name))
	return err
}

// printSummary prints what a restore replaces.
func printSummary(out io.Writer, name string, s backup.Summary, withAnalytics bool) error {
	c := s.Counts
	analytics := "not restored"
	switch {
	case withAnalytics:
		analytics = fmt.Sprintf("restored (%d rows)", s.AnalyticsRows)
	case s.HasAnalytics:
		analytics = "in the backup, not restored (use --analytics)"
	}
	_, err := fmt.Fprintf(out, "Backup:    %s\nCreated:   %s by npme %s (schema %d, this npme %d)\n"+
		"Contents:  %d hosts, %d certificates, %d users, %d API tokens, %d sites (%s), %d apps, %d notification channels, %d uptime monitors\n"+
		"Analytics: %s\n"+
		"The restore replaces the whole configuration of this instance, including users, API tokens and passkeys.\n",
		name, s.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC"), s.NPMEVersion, s.ConfigSchema, s.CurrentSchema,
		c["hosts"], c["certificates"], c["users"], c["api_tokens"], c["sites"], mib(s.SitesBytes), c["apps"],
		c["notify_channels"], c["uptime_monitors"], analytics)
	if err != nil || len(s.AppsMovedAside) == 0 {
		return err
	}
	if _, err := fmt.Fprintln(out, "These apps are not in the backup. Their folders (with the app data) are moved to restore/orphaned-apps-<time> in the data folder, not deleted:"); err != nil {
		return err
	}
	for _, a := range s.AppsMovedAside {
		if _, err := fmt.Fprintf(out, "  - %s (%s)\n", a.Name, a.ID); err != nil {
			return err
		}
	}
	return nil
}

// printMovedApps prints where the restore moved the folders of apps the backup does not have.
func printMovedApps(out io.Writer, apps []backup.OrphanedApp) error {
	if len(apps) == 0 {
		return nil
	}
	if _, err := fmt.Fprintln(out, "Folders of apps that are not in the backup were moved aside (delete them when you do not need the data):"); err != nil {
		return err
	}
	for _, a := range apps {
		if _, err := fmt.Fprintf(out, "  - %s (%s): %s\n", a.Name, a.ID, a.Path); err != nil {
			return err
		}
	}
	return nil
}
