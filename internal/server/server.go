// Package server wires all services into the admin HTTPS server.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/tlsself"
)

const (
	maxBodyBytes    = 1 << 20
	shutdownTimeout = 10 * time.Second
)

// Run starts the admin server and blocks until ctx is done or the server fails.
// The bound address is sent on ready (if not nil) once the listener is open.
func Run(ctx context.Context, cfg config.Config, log *slog.Logger, ready chan<- string) error {
	key, err := secretbox.LoadMasterKey(cfg)
	if err != nil {
		return err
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
	if err := secretbox.VerifyOrInit(ctx, st, box); err != nil {
		return fmt.Errorf("verify master key: %w", err)
	}

	now := time.Now
	users := auth.NewUsers(st)
	setup := auth.NewSetup(st, users)
	claimed, err := setup.Claimed(ctx)
	if err != nil {
		return fmt.Errorf("check setup state: %w", err)
	}
	if !claimed {
		code, err := setup.RotateCode(ctx)
		if err != nil {
			return fmt.Errorf("create setup code: %w", err)
		}
		// The operator needs this line at every NPME_LOG_LEVEL.
		slog.New(alwaysEnabled{log.Handler()}).Warn(
			"setup code (claim the instance with POST /api/v1/setup/claim, see README)", "code", code)
	}

	cert, fp, err := tlsself.EnsureCert(filepath.Join(cfg.DataDir, "tls"), cfg.AdminHostnames)
	if err != nil {
		return err
	}
	log.Info("admin TLS certificate ready", "sha256_fingerprint", fp)

	allow, err := adminnet.Parse(cfg.AdminAllow)
	if err != nil {
		return fmt.Errorf("NPME_ADMIN_ALLOW: %w", err)
	}
	log.Info("admin allowlist", "cidrs", allow.CIDRs())
	if allow.AllowsEverything() {
		log.Warn("admin allowlist allows every address; the admin port is reachable from any network")
	}

	apiHandler, _ := api.New(api.Deps{
		Store:    st,
		Users:    users,
		Setup:    setup,
		Sessions: auth.NewSessions(st, now),
		Limiter:  auth.NewLoginLimiter(now),
		TOTP:     auth.NewTOTP(st, box, now),
		Tokens:   authz.NewTokens(st, now),
		Audit:    audit.NewLogger(st, now),
		Now:      now,
		Log:      log,
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		pctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if err := st.DB.PingContext(pctx); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("db unavailable"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/", bodyLimit(apiHandler))

	handler := allow.Middleware(mux, func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, api.Err(http.StatusForbidden, "admin_network_denied",
			"This address is not allowed to use the admin port.",
			"Connect from your local network or add your network to NPME_ADMIN_ALLOW."))
	})

	srv := &http.Server{
		Handler:           handler,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	ln, err := net.Listen("tcp", cfg.AdminListen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.AdminListen, err)
	}
	log.Info("admin server listening", "addr", ln.Addr().String())

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ServeTLS(ln, "", "") }()
	if ready != nil {
		select {
		case ready <- ln.Addr().String():
		case <-ctx.Done():
		}
	}

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

// bodyLimit rejects request bodies over 1 MiB on /api/ routes with 413 and
// marks all /api/ responses as not cacheable.
func bodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			if r.ContentLength > maxBodyBytes {
				writeProblem(w, api.Err(http.StatusRequestEntityTooLarge, "body_too_large",
					"The request body is larger than 1 MiB.", "Send a smaller request body."))
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// alwaysEnabled passes every record to the wrapped handler, whatever its level.
type alwaysEnabled struct{ slog.Handler }

func (alwaysEnabled) Enabled(context.Context, slog.Level) bool { return true }

func writeProblem(w http.ResponseWriter, err error) {
	var p *api.Problem
	if !errors.As(err, &p) {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}
