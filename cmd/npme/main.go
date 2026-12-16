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
	"syscall"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/server"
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
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		err := resetAdmin(ctx, os.Getenv, os.Args[2:], os.Stdout)
		stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, "reset-admin:", err)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: npme <serve|genkey|openapi|healthcheck|reset-admin [--admin-port-only]|version>")
}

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

// resetAdmin is "npme reset-admin [--admin-port-only]". It works while npme runs (a second process on the same
// database) and while it is stopped. It always sets the admin port access to network (the server re-reads it
// within 30 s). Without --admin-port-only it also gives the admin a new random password, which it writes to out
// only (never to a log or the audit log), turns TOTP off, deletes all passkeys and ends all sessions.
func resetAdmin(ctx context.Context, getenv func(string) string, args []string, out io.Writer) error {
	portOnly := false
	for _, a := range args {
		if a != "--admin-port-only" && a != "-admin-port-only" {
			return fmt.Errorf("unknown argument %q (usage: npme reset-admin [--admin-port-only])", a)
		}
		portOnly = true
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
	// A wrong master key fails here, before anything changes.
	if err := secretbox.VerifyOrInit(ctx, st, box); err != nil {
		return fmt.Errorf("verify master key: %w", err)
	}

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
	if !portOnly {
		password, err := randomString(resetPasswordLength)
		if err != nil {
			return err
		}
		user, err = auth.ResetAdmin(ctx, st, password)
		if errors.Is(err, auth.ErrNotFound) {
			return errors.New("no admin account yet: restart npme and use the setup code from its log")
		}
		if err != nil {
			return fmt.Errorf("reset the admin account: %w", err)
		}
		if _, err := fmt.Fprintf(out, "Admin %q: new password %s\nTwo-factor login and passkeys were removed; all sessions ended.\n",
			user.Username, password); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(out, "Port 8081 accepts your local network again (within 30 seconds)."); err != nil {
		return err
	}
	targetKind := ""
	if user.ID != "" {
		targetKind = "user"
	}
	actor := authz.Principal{Kind: authz.PrincipalSystem, Label: "npme reset-admin"}
	if err := audit.NewLogger(st, time.Now).Record(ctx, actor, "local", "auth.admin_reset", targetKind, user.ID,
		map[string]any{"admin_port": string(adminnet.AccessNetwork), "login_reset": !portOnly}); err != nil {
		return fmt.Errorf("the reset is done, but the audit entry could not be stored: %w", err)
	}
	return nil
}

func serve() error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return server.Run(ctx, cfg, log, nil)
}

// healthcheck calls /healthz on the local admin port. The certificate is
// self-signed and the target is always 127.0.0.1, so verification is skipped.
func healthcheck() error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(cfg.AdminListen)
	if err != nil {
		return fmt.Errorf("invalid NPME_ADMIN_LISTEN %q: %w", cfg.AdminListen, err)
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // localhost only
	}
	resp, err := client.Get("https://" + net.JoinHostPort("127.0.0.1", port) + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	return nil
}
