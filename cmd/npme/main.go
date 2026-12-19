// Command npme is a reverse proxy manager.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"
	_ "time/tzdata" // the slim image has no zone database: TZ (quiet hours) still works

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/privdrop"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/server"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

const (
	keyAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	keyLength   = 48

	resetPasswordLength = 20 // new admin password of npme reset-admin
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "genkey":
		if err := genkey(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "genkey:", err)
			os.Exit(1)
		}
	case "version":
		fmt.Printf("npme %s (%s)\n", version.Version, version.Commit)
	case "openapi":
		_, h := api.New(api.Deps{})
		b, err := api.OpenAPIYAML(h)
		if err != nil {
			fmt.Fprintln(os.Stderr, "openapi:", err)
			os.Exit(1)
		}
		_, _ = os.Stdout.Write(b)
	case "serve":
		if err := serve(); err != nil {
			fmt.Fprintln(os.Stderr, "serve:", err)
			os.Exit(1)
		}
	case "healthcheck":
		if err := healthcheck(); err != nil {
			fmt.Fprintln(os.Stderr, "healthcheck:", err)
			os.Exit(1)
		}
	case "reset-admin":
		// In apps mode or with NPME_PUID/NPME_PGID `docker exec` runs as root: drop to the data owner before any file
		// is read (config.Load reads _FILE secrets), so the database files never get a root owner. Otherwise (like
		// serve) npme may run as root on a root-owned /data, and nothing is dropped.
		if _, err := dropPrivileges(os.Getenv, dataDirEnv(), nil, nil); err != nil {
			fmt.Fprintln(os.Stderr, "reset-admin:", err)
			os.Exit(1)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		err := resetAdmin(ctx, os.Getenv, os.Args[2:], os.Stdout)
		stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, "reset-admin:", err)
			os.Exit(1)
		}
	case "fleet-reset":
		// like reset-admin: drop to the data owner first, so the database files never get a root owner
		if _, err := dropPrivileges(os.Getenv, dataDirEnv(), nil, nil); err != nil {
			fmt.Fprintln(os.Stderr, "fleet-reset:", err)
			os.Exit(1)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		err := fleetReset(ctx, os.Getenv, os.Args[2:], os.Stdout)
		stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, "fleet-reset:", err)
			os.Exit(1)
		}
	case "backup", "restore":
		// like reset-admin: in apps mode or with NPME_PUID/NPME_PGID `docker exec` runs as root, and backups, database
		// and site files must keep the data owner. npme backup --apps keeps the capabilities apps need: it reads the app
		// folders as the app uids through npme sandbox-exec (P18).
		var caps []privdrop.Cap
		if os.Args[1] == "backup" && slices.Contains(os.Args[2:], "--apps") {
			caps = privdrop.AppCaps
		}
		if _, err := dropPrivileges(os.Getenv, dataDirEnv(), caps, nil); err != nil {
			fmt.Fprintln(os.Stderr, os.Args[1]+":", err)
			os.Exit(1)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		var err error
		if os.Args[1] == "backup" {
			err = backupCmd(ctx, os.Getenv, os.Args[2:], os.Stdout)
		} else {
			err = restoreCmd(ctx, os.Getenv, os.Args[2:], os.Stdin, os.Stdout, stdinIsTerminal())
		}
		stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, os.Args[1]+":", err)
			os.Exit(1)
		}
	case "sandbox-exec":
		os.Exit(sandbox.ExecMain(os.Args[2:]))
	case "deploy":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		err := deploy(ctx, os.Getenv, os.Args[2:], os.Stdout)
		stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, "deploy:", err)
			if errors.As(err, new(usageError)) {
				os.Exit(2)
			}
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: npme <serve|genkey|openapi|healthcheck|reset-admin [--admin-port-only] [--revoke-tokens]|fleet-reset|backup [--analytics] [--apps]|"+
		"restore <file> [--analytics] [--yes]|deploy --site <site>|--app <app> <folder|archive>|version>")
}

// stdinIsTerminal reports whether stdin is a terminal (npme restore asks there instead of needing --yes). docker exec
// without -it gives /dev/null, which is no terminal.
func stdinIsTerminal() bool { return isTerminal(int(os.Stdin.Fd())) }

// randomString returns n random characters from keyAlphabet ([A-Za-z0-9]).
func randomString(n int) (string, error) {
	max := big.NewInt(int64(len(keyAlphabet)))
	b := make([]byte, n)
	for i := range b {
		v, err := rand.Int(rand.Reader, max) // uniform, no modulo bias
		if err != nil {
			return "", err
		}
		b[i] = keyAlphabet[v.Int64()]
	}
	return string(b), nil
}

// genkey writes a random master key of keyLength characters from [A-Za-z0-9] plus a newline.
func genkey(w io.Writer) error {
	key, err := randomString(keyLength)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", key)
	return err
}

// resetAdmin is "npme reset-admin [--admin-port-only] [--revoke-tokens]". It works while npme runs (a second process on the same
// database) and while it is stopped. It always sets the admin port access to network (the server re-reads it
// within 30 s). Without --admin-port-only it also gives the admin a new random password, which it writes to out
// only (never to a log or the audit log), turns TOTP off, deletes all passkeys and ends all sessions.
func resetAdmin(ctx context.Context, getenv func(string) string, args []string, out io.Writer) error {
	portOnly, revokeTokens := false, false
	for _, a := range args {
		switch a {
		case "--admin-port-only", "-admin-port-only":
			portOnly = true
		case "--revoke-tokens", "-revoke-tokens":
			revokeTokens = true
		default:
			return fmt.Errorf("unknown argument %q (usage: npme reset-admin [--admin-port-only] [--revoke-tokens])", a)
		}
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	key, err := secretbox.LoadMasterKey(cfg)
	if err != nil {
		return err
	}
	if cfg.DBDriver == config.DriverSQLite {
		// store.Open would create a new, empty database: a wrong NPME_DATA_DIR must fail instead.
		if _, err := os.Stat(store.SQLitePath(cfg.DBDSN)); err != nil {
			return fmt.Errorf("no npme database (check NPME_DATA_DIR and NPME_DB_DSN): %w", err)
		}
	}
	st, err := store.Open(ctx, cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		return err
	}
	defer st.Close()
	box, err := secretbox.New(key)
	if err != nil {
		return err
	}
	// A database without the master key check value was never used by npme serve (a wrong or empty database, for
	// example a wrong NPME_DB_DSN): VerifyOrInit would accept any key there.
	if _, ok, err := st.KVGet(ctx, secretbox.CheckKey); err != nil {
		return err
	} else if !ok {
		return errors.New("this database was never used by npme (check NPME_DATA_DIR and NPME_DB_DSN)")
	}
	// A wrong master key fails here, before anything changes.
	if err := secretbox.VerifyOrInit(ctx, st, box); err != nil {
		return fmt.Errorf("verify master key: %w", err)
	}

	// record writes the audit entry; it never contains the password.
	var revoked int
	var oidcOnlyOff bool
	record := func(userID string, loginReset bool) error {
		targetKind := ""
		if userID != "" {
			targetKind = "user"
		}
		actor := authz.Principal{Kind: authz.PrincipalSystem, Label: "npme reset-admin"}
		return audit.NewLogger(st, time.Now).Record(ctx, actor, "local", "auth.admin_reset", targetKind, userID,
			map[string]any{"admin_port": string(adminnet.AccessNetwork), "login_reset": loginReset, "revoked_tokens": revoked,
				"oidc_only_disabled": oidcOnlyOff})
	}
	const portLine = "Port 8081 accepts your local network again (within 30 seconds)."

	var user auth.User
	if !portOnly {
		claimed, err := auth.NewSetup(st, auth.NewUsers(st)).Claimed(ctx)
		if err != nil {
			return err
		}
		if !claimed {
			return errors.New("no admin account yet: restart npme and use the setup code from its log")
		}
	}
	if err := adminnet.SaveAccess(ctx, st, adminnet.AccessNetwork); err != nil {
		return fmt.Errorf("reset the admin port access: %w", err)
	}
	// Every reset turns sign-in with OIDC only off: it is the way back in when the identity provider is down.
	if oidcOnlyOff, err = sso.DisableOIDCOnly(ctx, st); err != nil {
		return fmt.Errorf("turn off sign-in with OIDC only: %w", err)
	}
	if oidcOnlyOff {
		if _, err := fmt.Fprintln(out, "Sign-in with OIDC only was turned off: password and passkey sign-in work again."); err != nil {
			return err
		}
	}
	// The audit entry names the number of revoked tokens (never the tokens); it counts only what was revoked.
	if !portOnly {
		password, err := randomString(resetPasswordLength)
		if err != nil {
			return err
		}
		user, revoked, err = auth.ResetAdmin(ctx, st, password, auth.ResetOptions{RevokeTokens: revokeTokens})
		if err != nil {
			// The admin port is reset already (the account and the tokens are not): say so and record it.
			_, _ = fmt.Fprintln(out, portLine)
			if errors.Is(err, auth.ErrNotFound) {
				err = errors.New("no admin account yet: restart npme and use the setup code from its log")
			} else {
				err = fmt.Errorf("reset the admin account: %w", err)
			}
			if aerr := record("", false); aerr != nil {
				err = errors.Join(err, fmt.Errorf("store the audit entry: %w", aerr))
			}
			return err
		}
		if _, err := fmt.Fprintf(out, "Admin %q: new password %s\n"+
			"Two-factor login, passkeys and single sign-on links were removed; all sessions ended.\n"+
			"All OAuth grants (MCP clients) were revoked; approve the clients again.\n"+
			"If sign-in answers 429, wait 15 minutes or restart npme.\n"+
			"%s\n",
			user.Username, password, tokenLine(revokeTokens, revoked)); err != nil {
			return err
		}
	} else if revokeTokens {
		var err error
		if _, revoked, err = auth.ResetAdmin(ctx, st, "", auth.ResetOptions{AdminPortOnly: true, RevokeTokens: true}); err != nil {
			// The admin port is reset already: say so and record it, like the full reset.
			_, _ = fmt.Fprintln(out, portLine)
			err = fmt.Errorf("revoke the API tokens: %w", err)
			if aerr := record("", false); aerr != nil {
				err = errors.Join(err, fmt.Errorf("store the audit entry: %w", aerr))
			}
			return err
		}
		if _, err := fmt.Fprintln(out, tokenLine(true, revoked)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(out, portLine); err != nil {
		return err
	}
	if err := record(user.ID, !portOnly); err != nil {
		return fmt.Errorf("the reset is done, but the audit entry could not be stored: %w", err)
	}
	return nil
}

func tokenLine(revoked bool, n int) string {
	if revoked {
		return fmt.Sprintf("%d API token(s) were revoked.", n)
	}
	return "API tokens were not changed; review them under Tokens."
}

// dataDirEnv is NPME_DATA_DIR (default /data), read before config.Load for the privilege drop.
func dataDirEnv() string {
	if d := os.Getenv("NPME_DATA_DIR"); d != "" {
		return d
	}
	return "/data"
}

func serve() error {
	// Apps mode starts as root only to drop at once (Ruling 1): switch to the data owner before any file is read
	// (config.Load reads the _FILE secrets, Run the master key), keeping the capabilities apps need and the nginx
	// group (P18: npme reads the PHP version folders of that group). With NPME_PUID/NPME_PGID (P18) a root start
	// gives a root-owned data folder to that user first and drops too (outside apps mode with no capability). Every
	// drop error ends npme: a partly switched process must not go on.
	note, err := dropPrivileges(os.Getenv, dataDirEnv(), privdrop.AppCaps, []int{nginxuser.GID})
	if err != nil {
		return err
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(log) // packages that log through slog.Default() write JSON at the configured level too
	switch {
	case note.Warn:
		log.Warn(note.Text)
	case note.Text != "":
		log.Info(note.Text)
	}
	// One npme per data folder: npme restore takes the same lock. The lock stays for every Run of the loop.
	lock, err := backup.Lock(cfg.DataDir)
	switch {
	case errors.Is(err, backup.ErrLocked):
		return fmt.Errorf("another npme serve (or npme restore) uses %s", cfg.DataDir)
	case errors.Is(err, backup.ErrLockUnsupported):
		log.Warn("the data folder has no file locks: npme cannot detect a second npme on it; stop npme before npme restore",
			"dir", cfg.DataDir, "error", err)
	case err != nil:
		return err
	}
	defer lock.Release()
	eng, err := server.BackupEngine(cfg, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return serveLoop(ctx,
		func(ctx context.Context) error { return server.Run(ctx, cfg, log, nil) },
		func(ctx context.Context) error { return applyRestore(ctx, eng, log) })
}

// healthcheck calls /healthz on the local admin port. The certificate is
// self-signed and the target is always 127.0.0.1, so verification is skipped.
func healthcheck() error {
	u, err := healthcheckURL(os.Getenv)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // localhost only
	}
	resp, err := client.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	return nil
}

// healthcheckURL is the /healthz URL of the admin port from NPME_ADMIN_LISTEN (default :8081). It reads only that
// variable, never config.Load: in apps mode Docker runs the healthcheck as root without CAP_DAC_OVERRIDE, which
// cannot read the 0400 _FILE secrets owned by npme.
func healthcheckURL(getenv func(string) string) (string, error) {
	listen := getenv("NPME_ADMIN_LISTEN")
	if listen == "" {
		listen = ":8081"
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("invalid NPME_ADMIN_LISTEN %q: %w", listen, err)
	}
	return "https://" + net.JoinHostPort("127.0.0.1", port) + "/healthz", nil
}
