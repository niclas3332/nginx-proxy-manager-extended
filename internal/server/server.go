// Package server wires all services into the admin HTTPS server.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/tlsself"
)

const (
	maxBodyBytes    = 1 << 20
	shutdownTimeout = 10 * time.Second

	maxCloudflareBody = 64 << 10
)

var cloudflareClient = &http.Client{Timeout: 30 * time.Second}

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

	_, adminPortText, err := net.SplitHostPort(cfg.AdminListen)
	if err != nil {
		return fmt.Errorf("NPME_ADMIN_LISTEN %q: %w", cfg.AdminListen, err)
	}
	adminPort, err := net.LookupPort("tcp", adminPortText)
	if err != nil {
		return fmt.Errorf("NPME_ADMIN_LISTEN %q: %w", cfg.AdminListen, err)
	}
	if adminPort != 0 && adminPort == cfg.HTTPPort {
		return fmt.Errorf("NPME_HTTP_PORT and NPME_ADMIN_LISTEN use the same port %d", adminPort)
	}
	if adminPort != 0 && adminPort == cfg.HTTPSPort {
		return fmt.Errorf("NPME_HTTPS_PORT and NPME_ADMIN_LISTEN use the same port %d", adminPort)
	}
	if cfg.HTTPSPort != 0 && cfg.HTTPSPort == cfg.HTTPPort {
		return fmt.Errorf("NPME_HTTP_PORT and NPME_HTTPS_PORT use the same port %d", cfg.HTTPPort)
	}
	if os.Getuid() == 0 {
		log.Warn("npme runs as root: the nginx workers then run as another user and cannot reach the admin socket, " +
			"so an admin host answers 502. Run npme as a non-root user.")
	}
	runDir, err := filepath.Abs(cfg.RunDir)
	if err != nil {
		return fmt.Errorf("NPME_RUN_DIR: %w", err)
	}
	adminSocket := filepath.Join(runDir, "admin", "admin.sock")

	repo := hosts.NewRepo(st, now)
	if err := seedDefaults(ctx, st, repo); err != nil {
		return fmt.Errorf("seed defaults: %w", err)
	}
	ipv6 := canBindIPv6()
	log.Info("nginx options", "http_port", cfg.HTTPPort, "https_port", cfg.HTTPSPort, "ipv6", ipv6, "resolver", cfg.Resolver, "stream_module", cfg.StreamModule)
	dataDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("NPME_DATA_DIR: %w", err)
	}
	nginxDir := filepath.Join(dataDir, "nginx")
	certsDir, acmeDir := filepath.Join(dataDir, "certs"), filepath.Join(dataDir, "acme")
	// certs holds private keys (only npme and nginx, same user); nginx serves the challenge files from acme.
	for dir, mode := range map[string]os.FileMode{certsDir: 0o700, acmeDir: 0o755} {
		if err := os.MkdirAll(dir, mode); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}
	// MkdirAll keeps the mode of an existing directory
	if err := os.Chmod(certsDir, 0o700); err != nil {
		return fmt.Errorf("chmod %s: %w", certsDir, err)
	}
	opts := nginx.Options{
		RunDir: runDir, HTTPPort: cfg.HTTPPort, HTTPSPort: cfg.HTTPSPort, IPv6: ipv6, Resolver: cfg.Resolver, StreamModule: cfg.StreamModule,
		CertsDir: certsDir, ACMEWebroot: acmeDir, AdminSocket: adminSocket,
	}
	if cfg.Nginx {
		check := opts
		check.GenDir = filepath.Join(nginxDir, "gens", "0") // the real generation dirs differ only in the last element
		if err := check.Validate(); err != nil {
			return fmt.Errorf("check NPME_HTTP_PORT, NPME_HTTPS_PORT, NPME_RESOLVER, NPME_RUN_DIR, NPME_NGINX_STREAM_MODULE and NPME_DATA_DIR: %w", err)
		}
	}
	var (
		ctl     *nginx.Controller // nil with NPME_NGINX=off
		applier proxy.Applier
	)
	if cfg.Nginx {
		mgr := nginx.NewManager(nginxDir, &nginx.ExecTester{Bin: cfg.NginxBin, RunDir: runDir})
		ctl = &nginx.Controller{Manager: mgr, Supervisor: nginx.NewSupervisor(cfg.NginxBin, runDir, mgr.CurrentConf, log), Options: opts}
		applier = proxy.NginxApplier(ctl)
	} else {
		// generations and diffs as usual, without config test and process
		applier = proxy.NginxApplier(&nginx.Controller{Manager: nginx.NewManager(nginxDir, noTest{}), Options: opts})
	}
	auditLog := audit.NewLogger(st, now)
	svc := proxy.NewService(st, repo, applier, auditLog, []int{cfg.HTTPPort, cfg.HTTPSPort, adminPort})
	svc.SetLogger(log)
	svc.SetAdminPort(adminPort)

	certRepo := certs.NewRepo(st, box, now)
	issuer := &certs.LegoIssuer{Accounts: certRepo, Webroot: acmeDir, CAURL: cfg.ACMECAURL}
	certsSvc := certs.NewService(st, certRepo, issuer, certsDir, svc, auditLog, now)
	certsSvc.SetLogger(log)
	if u, err := url.Parse(cfg.ACMECAURL); err == nil && cfg.ACMECAURL != "" {
		log.Info("NPME_ACME_CA_URL replaces Let's Encrypt for all certificates", "url", u.Redacted())
	}
	// nginx loads the certificate files of every ready certificate: write them before nginx starts.
	if err := certsSvc.Sync(ctx); err != nil {
		return fmt.Errorf("write certificate files to %s: %w", certsDir, err)
	}

	// nginx, the Cloudflare refresh and the certificate worker stop after the admin server has shut down
	// (deferred, before st.Close).
	bgCtx, bgCancel := context.WithCancel(context.WithoutCancel(ctx))
	var bg sync.WaitGroup
	defer func() {
		bgCancel()
		bg.Wait()
	}()
	if cfg.Nginx {
		startNginx(ctx, bgCtx, &bg, svc, ctl, log)
		bg.Go(func() { proxy.RefreshCloudflare(bgCtx, svc, fetchCloudflare, 0, log) })
		bg.Go(func() { certsSvc.Run(bgCtx) })
	} else {
		log.Warn("NPME_NGINX=off: nginx is not started, only the admin API runs; certificates are not ordered or renewed")
	}

	apiHandler, _ := api.New(api.Deps{
		Store:    st,
		Users:    users,
		Setup:    setup,
		Sessions: auth.NewSessions(st, now),
		Limiter:  auth.NewLoginLimiter(now),
		TOTP:     auth.NewTOTP(st, box, now),
		Tokens:   authz.NewTokens(st, now),
		Audit:    auditLog,
		Proxy:    svc,
		Certs:    certsSvc,
		Nginx:    ctl,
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
		if ctl != nil && !ctl.Supervisor.Status().Running {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("nginx down"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/", bodyLimit(apiHandler))

	handler := allow.Middleware(rejectProxied(mux), func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, api.Err(http.StatusForbidden, "admin_network_denied",
			"This address is not allowed to use the admin port.",
			"Connect from your local network or add your network to NPME_ADMIN_ALLOW."))
	})

	srv := newHTTPServer(handler)
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	// The admin host in nginx proxies to this unix socket (plain HTTP). Only the same user (nginx) can connect, so
	// the IP allowlist does not apply here; the admin host's network policy and access list do. The socket also
	// listens with NPME_NGINX=off: nothing connects to it then.
	sockSrv := newHTTPServer(rejectProxied(socketClientIP(mux)))
	ln, err := net.Listen("tcp", cfg.AdminListen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.AdminListen, err)
	}
	sockLn, err := listenAdminSocket(adminSocket)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("admin socket %s (check NPME_RUN_DIR): %w", adminSocket, err)
	}
	log.Info("admin server listening", "addr", ln.Addr().String(), "socket", adminSocket)

	errCh := make(chan error, 2)
	go func() { errCh <- srv.ServeTLS(ln, "", "") }()
	go func() { errCh <- sockSrv.Serve(sockLn) }()
	if ready != nil {
		select {
		case ready <- ln.Addr().String():
		case <-ctx.Done():
		}
	}

	var serveErr error
	select {
	case serveErr = <-errCh:
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var errs []error
	for _, s := range []*http.Server{srv, sockSrv} {
		if err := s.Shutdown(sctx); err != nil {
			_ = s.Close()
			errs = append(errs, fmt.Errorf("shutdown: %w", err))
		}
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return errors.Join(errs...)
}

// newHTTPServer returns a server with the admin timeouts and header limit.
func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// listenAdminSocket prepares the socket directory, removes a stale socket file and listens on path with mode 0600.
// Closing the listener removes the file.
func listenAdminSocket(path string) (net.Listener, error) {
	if err := ensureSocketDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("remove stale socket: %w", err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// ensureSocketDir creates dir with mode 0700. An existing dir must be a real directory (not a symlink) owned by
// this process's user; its mode is set to 0700. Only this user (and nginx, which runs as the same user) may reach
// the socket.
func ensureSocketDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s must be a directory, not a symlink or file", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot read the owner", dir)
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is owned by uid %d, not by the npme user (uid %d)", dir, st.Uid, os.Getuid())
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// socketClientIP takes the client address from X-Real-IP, which the admin host in nginx always sets: requests on
// the unix socket have no peer address. A missing or invalid header is answered with 400.
func socketClientIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vals := r.Header.Values("X-Real-IP")
		var ip netip.Addr
		err := errors.New("missing")
		if len(vals) == 1 {
			ip, err = netip.ParseAddr(strings.TrimSpace(vals[0]))
		}
		if err != nil {
			writeProblem(w, api.Err(http.StatusBadRequest, "bad_client_ip",
				"The request on the admin socket has no valid X-Real-IP header.",
				"Reach the admin socket only through the admin host in nginx."))
			return
		}
		r.RemoteAddr = net.JoinHostPort(ip.WithZone("").String(), "0")
		next.ServeHTTP(w, r)
	})
}

// seedDefaults creates the default proxy profiles once, in one transaction.
func seedDefaults(ctx context.Context, st *store.Store, repo *hosts.Repo) error {
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	if err := repo.SeedDefaults(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// canBindIPv6 reports whether this container can open IPv6 sockets; nginx listens on [::] only then.
func canBindIPv6() bool {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// startNginx applies the stored hosts and starts the nginx supervisor in bg. If the apply fails, nginx starts
// with the last good generation. Without any generation nginx cannot start: the admin API runs alone, and
// nginx starts as soon as a change through the API has activated a config.
func startNginx(ctx, bgCtx context.Context, bg *sync.WaitGroup, svc *proxy.Service, ctl *nginx.Controller, log *slog.Logger) {
	applyErr := svc.Apply(ctx)
	if applyErr != nil {
		log.Error("applying the stored hosts to nginx failed", "error", applyErr)
	}
	bg.Go(func() {
		if ctl.Manager.ActiveName() == "" {
			log.Error("nginx is not running: there is no valid nginx config; fix the hosts through the admin API, nginx starts once a config is active")
			t := time.NewTicker(time.Second)
			defer t.Stop()
			for ctl.Manager.ActiveName() == "" {
				select {
				case <-bgCtx.Done():
					return
				case <-t.C:
				}
			}
		} else if applyErr != nil {
			log.Error("nginx starts with the last good config", "generation", ctl.Manager.ActiveName())
		}
		if err := ctl.Supervisor.Run(bgCtx); err != nil {
			log.Error("nginx supervisor", "error", err)
		}
	})
}

// fetchCloudflare returns the body of a Cloudflare IP range list. Larger bodies than 64 KiB are an error, so a
// cut-off line can never become a wider prefix.
func fetchCloudflare(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := cloudflareClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxCloudflareBody+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxCloudflareBody {
		return "", fmt.Errorf("response is larger than %d bytes", maxCloudflareBody)
	}
	return string(b), nil
}

// noTest accepts every config: with NPME_NGINX=off there is no nginx to test it with.
type noTest struct{}

func (noTest) Test(context.Context, string) error { return nil }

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

// proxiedHeader is set by every proxy location nginx renders. A request that carries it came through a proxy
// host: the admin server would see nginx's loopback or container address, which the allowlist always accepts.
const proxiedHeader = "X-NPME-Proxied"

// rejectProxied answers 403 to every request that came through a proxy host.
func rejectProxied(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values(proxiedHeader)) > 0 {
			writeProblem(w, api.Err(http.StatusForbidden, "proxied_request",
				"This request came through a proxy host.",
				"The admin API cannot be reached through a proxy host. Use the admin port directly."))
			return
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
