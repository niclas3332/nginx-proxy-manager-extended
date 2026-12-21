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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/blocknet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/buildq"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/builds"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/crowdsec"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnsmgmt"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/domainexp"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/errorlog"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/histimport"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/mcpserver"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/notify"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/npmimport"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/oauth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/osv"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/privdrop"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/security"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/segments"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sysstats"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/tlsself"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uablock"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/webui"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/wizard"
)

const (
	maxBodyBytes = 1 << 20
	// shutdownTimeout bounds the shutdown of the HTTP servers: servers 5 s + builds 15 s + apps 65 s = 85 s of
	// the 90 s stop grace, 5 s are left for nginx, uptime, notify, RunStore and the analytics flush.
	shutdownTimeout = 5 * time.Second

	maxCloudflareBody = 64 << 10

	// analyticsReadyTimeout bounds the wait for the visitor salt before the access log reader starts.
	analyticsReadyTimeout = 15 * time.Second
	sessionSweepInterval  = time.Hour
	accessLogReadBuffer   = 4 << 20 // SO_RCVBUF of the access log socket
	errorLogReadBuffer    = 1 << 20 // SO_RCVBUF of the error log socket

	adminAccessRefresh = 30 * time.Second // how often the admin port access setting is re-read

	appsShutdownTimeout = 65 * time.Second // the longest app stop timeout (60 s) plus a margin
)

var cloudflareClient = &http.Client{Timeout: 30 * time.Second}

// ErrRestart is returned by Run after a normal shutdown that a confirmed restore asked for: npme serve applies the
// restore and calls Run again in the same process.
var ErrRestart = errors.New("server: restart requested")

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
	// The fleet tables exist only while the fleet role is not off (older npme versions cannot restore a backup
	// with them); role off drops tables left by an older fleet build. The SSH identity is created once.
	if dropped, err := fleetstore.NewRepo(st, nil).PrepareTables(ctx); err != nil {
		return fmt.Errorf("fleet tables: %w", err)
	} else if dropped {
		log.Info("fleet: dropped the fleet tables (fleet is off)")
	}
	fleetIdentity, err := fleet.LoadIdentity(ctx, st, box)
	if err != nil {
		return fmt.Errorf("fleet identity: %w", err)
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
	gate := adminnet.NewGate(allow)
	access, err := adminnet.LoadAccess(ctx, st)
	if err != nil {
		log.Error("admin port access setting", "error", err) // an unreadable setting means network
	}
	if access == adminnet.AccessLoopback {
		gate.Set(access)
		log.Info("admin port limited to this machine (setting)")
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
	statusSocket := filepath.Join(runDir, "status", "status.sock")
	accessLogSocket := filepath.Join(runDir, "log", "access.sock")
	errorLogSocket := filepath.Join(runDir, "log", "error.sock")
	deploySocket := filepath.Join(runDir, "deploy", "deploy.sock")
	fleetSocket := filepath.Join(runDir, "fleet", "fleet.sock")
	blockDir := filepath.Join(runDir, "blocks")
	csBlockDir := filepath.Join(runDir, "blocks-cs") // CrowdSec marker files; the scanner removes files it does not own
	// P18 g3a: range blocks (geo file, an nginx reload), CrowdSec captcha markers and the captcha and AppSec sockets
	blockNetFile := filepath.Join(runDir, "blocks-net.conf")
	uaBlockFile := filepath.Join(runDir, "blocks-ua.conf") // F6: blocked user agents (map file, an nginx reload)
	// F6 Task 18: the addresses nginx never rate limits (the scanner's never-block set; geo file, an nginx reload)
	rlExemptFile := filepath.Join(runDir, "ratelimit-exempt.conf")
	captchaDir := filepath.Join(runDir, "blocks-captcha")
	captchaSocket := filepath.Join(runDir, "captcha", "captcha.sock")
	appsecSocket := filepath.Join(runDir, "appsec", "appsec.sock")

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
	sitesDir := filepath.Join(dataDir, "sites") // 0755 with .tmp 0700, created by sitesSvc.Load
	// apps 0711 with .tmp 0700 and <RunDir>/apps 0700 are created by appsSvc.Load, runtimes by appsMode: apps mode only
	appsDir, appMarkerDir := filepath.Join(dataDir, "apps"), filepath.Join(runDir, "apps")
	runtimesDir := filepath.Join(dataDir, "runtimes")
	// builds 0700 (0711 in apps mode: fixDataPerms, and every sandboxed build) with .tmp and logs 0700, created by
	// buildsSvc.Load
	buildsDir := filepath.Join(dataDir, "builds")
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
		CertsDir: certsDir, ACMEWebroot: acmeDir, AdminSocket: adminSocket, StatusSocket: statusSocket,
		SitesDir: sitesDir, DeploySocket: deploySocket, // also with NPME_NGINX=off: renders of site hosts need them
		FleetSocket: fleetSocket, // the admin host proxies /api/fleet/{pair,connect} to it
		// also outside apps mode: an app host left from apps mode must still render
		AppsDir: appsDir, AppMarkerDir: appMarkerDir,
		// also with NPME_NGINX=off: a host with CrowdSec AppSec must render
		AppSecSocket: appsecSocket,
	}
	if cfg.Nginx {
		opts.AccessLogSocket = accessLogSocket // streams are not tracked; the ingest runs only with nginx
		opts.ErrorLogSocket = errorLogSocket
		opts.BlockDir = blockDir
		opts.CrowdSecBlockDir = csBlockDir // always rendered: turning CrowdSec on or off never reloads nginx
		opts.BlockNetFile = blockNetFile   // written by blockNets before nginx starts
		opts.CaptchaDir, opts.CaptchaSocket = captchaDir, captchaSocket
		h3, err := nginx.HasHTTP3(ctx, cfg.NginxBin)
		switch {
		case err != nil:
			log.Warn("cannot read the nginx build options; HTTP/3 is off", "error", err)
		case !h3:
			log.Info("nginx has no HTTP/3 module; HTTP/3 is off")
		}
		opts.HTTP3 = h3
		// connections and requests per second for the System page; without the module the nginx values are "n/a"
		stub, err := nginx.HasStubStatus(ctx, cfg.NginxBin)
		switch {
		case err != nil:
			log.Warn("cannot read the nginx build options; the System page has no nginx values", "error", err)
		case !stub:
			log.Info("nginx has no stub_status module; the System page has no nginx values")
		default:
			opts.StubStatusSocket = nginx.StubStatusSocket(runDir)
		}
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
		uaFile  *uablock.File // nil with NPME_NGINX=off or when the file cannot be written (no user-agent check)
		// rlExempt is nil with NPME_NGINX=off or when the file cannot be written (then every address is rate limited)
		rlExempt *blocknet.File
	)
	// Blocked user agents (F6): the scanner hands the effective patterns to the file; it is written (empty) here, again
	// with the patterns before nginx starts, then with a reload at most every 2 s after a change. A file that cannot be
	// written leaves the user-agent check out of the config, so nginx still starts.
	if cfg.Nginx {
		uaFile = uablock.New(uaBlockFile, func() error {
			if ctl == nil || ctl.Supervisor == nil {
				return nil
			}
			if err := ctl.Supervisor.Reload(); err != nil && !errors.Is(err, nginx.ErrNotRunning) {
				return err
			}
			return nil
		}, log)
		if err := uaFile.Load(); err != nil {
			log.Error("blocked user agents: the user-agent file cannot be written (check NPME_RUN_DIR); user agents are not refused", "file", uaBlockFile, "error", err)
			uaFile = nil
		} else {
			opts.UABlockFile = uaBlockFile
		}
		// DoS limits (F6 Task 18): the scanner hands its never-block set to the exempt file; written here (the set of the
		// last run), again before nginx starts, then with a reload within 10 s after a change.
		rlExempt = blocknet.NewVar(rlExemptFile, "npme_rl_exempt", func() error {
			if ctl == nil || ctl.Supervisor == nil {
				return nil
			}
			if err := ctl.Supervisor.Reload(); err != nil && !errors.Is(err, nginx.ErrNotRunning) {
				return err
			}
			return nil
		}, log)
		if err := rlExempt.Load(); err != nil {
			log.Error("rate limits: the exempt file cannot be written (check NPME_RUN_DIR); never-blocked addresses are rate limited too", "file", rlExemptFile, "error", err)
			rlExempt = nil
		} else {
			opts.RateExemptFile = rlExemptFile
		}
	}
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
	svc.SetHTTPSPort(cfg.HTTPSPort)

	// Analytics: the database closes after the analytics service has stored its last rows (this defer runs after
	// the background defer below). The hooks are set before the first Apply (startNginx).
	m := metrics.New()
	an, adb, geo := openAnalytics(ctx, cfg, dataDir, st, auditLog, m, log)
	if adb != nil {
		defer func() {
			if err := adb.Close(); err != nil {
				log.Error("close analytics database", "error", err)
			}
			// a restart (ErrRestart) runs Run again: the GeoIP files of this run are closed
			if err := geo.Close(); err != nil {
				log.Error("close GeoIP databases", "error", err)
			}
		}()
	}
	// The start-up host state also feeds the error and scanner services below (not uptime: its reconciler starts
	// from the first Apply).
	startState, startStateErr := repo.LoadState(ctx, st.DB)
	if startStateErr != nil {
		log.Error("load hosts at start-up: analytics, error reporting and the scanner never-block set get the hosts only at the first apply", "error", startStateErr)
	} else {
		an.SetHosts(startState)
	}

	certRepo := certs.NewRepo(st, box, now)
	issuer := &certs.LegoIssuer{Accounts: certRepo, Webroot: acmeDir, CAURL: cfg.ACMECAURL}
	certsSvc := certs.NewService(st, certRepo, issuer, certsDir, svc, auditLog, now)
	certsSvc.SetLogger(log)
	if u, err := url.Parse(cfg.ACMECAURL); err == nil && cfg.ACMECAURL != "" {
		log.Info("NPME_ACME_CA_URL replaces Let's Encrypt for all certificates", "url", u.Redacted())
	}
	// Notifications: producers publish into the service, Run (below) stores and sends. The publishers are set
	// before the first Apply (startNginx).
	notifySvc := notify.New(notify.Options{
		Store: st, Box: box, Audit: auditLog, Metrics: m, Hosts: svc, Certs: certsSvc,
		Release: &notify.ReleaseChecker{BaseURL: "https://api.github.com", Repo: "niclas3332/nginx-proxy-manager-extended",
			Current: version.Version, ForcedOff: !cfg.UpdateCheck},
		Version: version.Version, Now: now, Log: log,
	})
	// Uptime: the hook gets every applied host state (under the proxy mutex), so the service reads hosts through
	// the repo on st.DB, never through the proxy service. SetOnApplied keeps one function: analytics, uptime,
	// error reporting and scanner blocker.
	var traffic uptime.TrafficSource // traffic checks read the analytics rollups; nil while storage is off
	if adb != nil {
		if q := an.Query(); q != nil {
			traffic = q.TrafficBaseline
		}
	}
	up := uptime.New(uptime.Options{
		Store: st, Box: box, Audit: auditLog, Events: notifySvc, Metrics: m, Traffic: traffic,
		Hosts:   func(ctx context.Context) (hosts.State, error) { return repo.LoadState(ctx, st.DB) },
		Version: version.Version, Now: now, Log: log,
	})
	// Error reporting: without analytics storage the sink stays a plain nil (a typed nil *analytics.Service would
	// be called). Unreadable settings → the defaults.
	var (
		sink    errorlog.Sink
		history func(ctx context.Context, from, to time.Time) ([]analytics.HostHour, error)
		broken  errorlog.BrokenQuery // broken endpoints read the raw rows; nil = "needs analytics storage"
	)
	if adb != nil {
		sink = an
		if q := an.Query(); q != nil {
			broken = q
			// the spike baselines start from the rollups of the last 24 h, so no warm-up after a restart
			history = func(ctx context.Context, from, to time.Time) ([]analytics.HostHour, error) {
				return q.HostHours(ctx, "", from, to)
			}
		}
	}
	errs := errorlog.New(errorlog.Options{Store: st, Sink: sink, Audit: auditLog, Events: notifySvc, Metrics: m,
		History: history, Broken: broken, Now: now, Log: log})
	if err := errs.Load(ctx); err != nil {
		log.Error("error reporting: load settings and open incidents", "error", err)
	}
	// Range blocks (P18 g3a #6): the scanner and CrowdSec hand their ranges to the range file; it is written before nginx
	// starts and then with an nginx reload (manual changes within 10 s, automatic ones at most every minute, removals
	// only every 5 minutes; see blocknet). Without nginx nothing is written.
	var blockNets *blocknet.File
	if cfg.Nginx {
		blockNets = blocknet.New(blockNetFile, func() error {
			if ctl == nil || ctl.Supervisor == nil {
				return nil
			}
			if err := ctl.Supervisor.Reload(); err != nil && !errors.Is(err, nginx.ErrNotRunning) {
				return err
			}
			return nil
		}, log)
		if err := blockNets.Load(); err != nil {
			log.Error("range blocks: the range file cannot be written (check NPME_RUN_DIR)", "file", blockNetFile, "error", err)
		}
	}
	var netSink blocknet.Sink
	var csNetSink crowdsec.NetSink
	if blockNets != nil {
		netSink, csNetSink = blockNets, blockNets
	}
	// CrowdSec access log file (P18 g3a #3): written by its own goroutine, fed by the analytics pipeline.
	accessLogFile := crowdsec.NewAccessLog(filepath.Join(dataDir, "logs", "access.log"), m, log)
	// The captcha directory on its own: when it cannot be created only captcha decisions are skipped; the ban markers
	// and ranges of the last run are still checked by csSvc.Load below.
	csCaptchaDir := captchaDir
	if err := ensureSocketDir(captchaDir); err != nil {
		log.Error("crowdsec: the captcha directory cannot be created (check NPME_RUN_DIR); captcha decisions are skipped", "dir", captchaDir, "error", err)
		csCaptchaDir = ""
	}
	// The CrowdSec service exists before the scanner: the scanner pushes its auto blocks to it (alert push).
	// F6 goal 6: the decision history and counters, only while analytics storage runs (Ruling R7)
	var csHistory crowdsec.HistorySink
	if h := an.CSHistory(); h != nil {
		csHistory = h
	}
	csSvc := crowdsec.New(crowdsec.Options{Store: st, Box: box, Dir: csBlockDir, CaptchaDir: csCaptchaDir, Nets: csNetSink,
		AccessLog: accessLogFile, History: csHistory, Events: notifySvc, Audit: auditLog, Metrics: m, Version: version.Version, Now: now, Log: log})
	// Scanner blocker: Load creates the block directory and its marker files before nginx starts.
	scan := scanner.New(scanner.Options{Store: st, Audit: auditLog, Events: notifySvc, Metrics: m, BlockDir: blockDir,
		Nets: netSink, Alerts: csSvc, Now: now, Log: log})
	if startStateErr == nil {
		errs.SetHosts(startState)
		scan.SetHosts(startState) // the never-block set must be there before the first access log line
	}
	// The fleet allow list (controller) or its copy (managed instance) is part of the never-block set from the start,
	// so Load releases the blocks inside it. This runs on this goroutine before SetOnSettingsSaved below and before
	// anything else uses the scanner (onSettings is still nil here); the fleet's own hooks are set in newFleet, after it.
	// Hostname allow entries (F6): the host watcher resolves them every 5 minutes and keeps the last good answers
	// (kv hostwatch.resolved), so a DNS outage after a restart still protects the owner's addresses.
	hostWatch := hostwatch.New(st, nil, now, log)
	if err := hostWatch.Load(ctx); err != nil {
		log.Error("hostwatch: the stored answers cannot be read; the hostname allow entries apply after their first lookup", "error", err)
	}
	scan.SetWatcher(hostWatch)
	if lists, err := fleet.AllowAtStart(ctx, fleetstore.NewRepo(st, now)); err != nil {
		log.Error("fleet: the fleet scanner allow list cannot be read; it applies after its next change (controller) or the next sync (managed instance)", "error", err)
	} else {
		if len(lists.CIDRs) > 0 {
			scan.SetSharedAllow(lists.CIDRs)
		}
		if len(lists.Hosts) > 0 {
			scan.SetSharedHosts(lists.Hosts)
		}
	}
	// the automatic fleet addresses (the instances never ban each other or their controller)
	if auto := fleet.AutoAtStart(ctx, fleetstore.NewRepo(st, now)); len(auto) > 0 {
		scan.SetFleetAuto(auto)
	}
	// the blocking rules copy of a managed instance replaces the rule fields of its own settings from the start
	if rules, controller, err := fleet.RulesAtStart(ctx, fleetstore.NewRepo(st, now)); err != nil {
		log.Error("fleet: the shared blocking rules cannot be read; this instance uses its own rules until the next sync", "error", err)
	} else if rules != nil {
		scan.SetFleetRulesFrom(rules, controller)
		svc.SetFleetResponses(rules.Responses, controller) // the fleet default of the block responses (nil from an older controller)
	}
	if uaFile != nil {
		scan.SetOnUserAgents(uaFile.Set) // Load and every later change hand the effective patterns to the file
	}
	if rlExempt != nil {
		// every change of the never-block set: written within 10 s, without the reload gap of the range blocks
		scan.SetOnNeverBlock(func(l []netip.Prefix) { rlExempt.SetNow(blocknet.SourceScanner, l) })
	}
	if err := scan.Load(ctx); errors.Is(err, scanner.ErrBlockDir) {
		log.Error("scanner: blocks are not applied (check NPME_RUN_DIR)", "dir", blockDir, "error", err)
	} else if err != nil {
		log.Error("scanner: blocks are not applied: loading the settings or blocks failed", "error", err)
	}
	// The CrowdSec block directory exists before nginx starts, with the mode of the scanner's (0700). Load empties
	// it while CrowdSec is off and keeps the files of the last run while it is on (fail closed until the first sync).
	csSvc.SetBlocker(scan)
	if err := ensureSocketDir(csBlockDir); err != nil {
		log.Error("crowdsec: the block directory cannot be created (check NPME_RUN_DIR)", "dir", csBlockDir, "error", err)
	} else if err := csSvc.Load(ctx); err != nil {
		log.Error("crowdsec: the block directory cannot be prepared", "dir", csBlockDir, "error", err)
	}
	if blockNets != nil {
		// the scanner's and CrowdSec's ranges of this start, before nginx reads the file
		if err := blockNets.Flush(); err != nil {
			log.Error("range blocks: the range file cannot be written (check NPME_RUN_DIR)", "file", blockNetFile, "error", err)
		}
	}
	if uaFile != nil {
		// the patterns of this start, before nginx reads the file
		if err := uaFile.Flush(); err != nil {
			log.Error("blocked user agents: the user-agent file cannot be written (check NPME_RUN_DIR)", "file", uaBlockFile, "error", err)
		}
	}
	if rlExempt != nil {
		// the never-block set of this start, before nginx reads the file
		if err := rlExempt.Flush(); err != nil {
			log.Error("rate limits: the exempt file cannot be written (check NPME_RUN_DIR)", "file", rlExemptFile, "error", err)
		}
	}
	// the global DoS defaults of this start (rule request_rate) are part of the first render; later changes (a local
	// save, the fleet's rules, an override) re-render through runLimits
	svc.InitLimits(scan.EffectiveSettings().RequestRate.Limits())
	// the answers to blocked addresses and limited requests (instance setting); a new fleet default re-renders through
	// RunResponses
	if err := svc.LoadResponses(ctx); err != nil {
		log.Error("block responses: the stored setting cannot be read; the defaults apply", "error", err)
	}
	limitsChanged := make(chan struct{}, 1)
	scan.SetOnLimits(func(scanner.RateRule) {
		select {
		case limitsChanged <- struct{}{}:
		default: // a change is already pending: runLimits reads the latest rule
		}
	})
	scan.SetOnSettingsSaved(csSvc.Nudge) // an allow-list change lifts CrowdSec blocks at once (non-blocking send)
	// Own traffic (F6): the scanner's own never-block addresses plus the analytics own list (its host names through the
	// host watcher, owner analytics.own) classify requests as own before the first access log line; both hooks
	// rebuild the set after a change (non-blocking).
	an.SetOwnSources(scan.OwnPrefixes, hostWatch)
	scan.AddOnSettingsSaved(an.RefreshOwn)
	hostWatch.OnChange(an.RefreshOwn)
	// P16b Ruling 32: the identity services come after the scanner and the token store.
	tokens := authz.NewTokens(st, now)
	ssoSvc := sso.New(sso.Options{Store: st, Box: box, Now: now, Log: log})
	oauthSvc := oauth.New(oauth.Options{
		Store: st, Tokens: tokens, Events: notifySvc, Metrics: m, Now: now, Log: log, Version: version.Version,
		Audit: func(ctx context.Context, actor authz.Principal, ip, action, kind, id string, details map[string]any) {
			if err := auditLog.Record(ctx, actor, ip, action, kind, id, details); err != nil {
				log.Error("record audit entry", "action", action, "error", err)
			}
		},
	})
	fleetSvc := newFleet(ctx, fleetDeps{
		store: st, identity: fleetIdentity, tokens: tokens, audit: auditLog, notify: notifySvc, proxy: svc, certs: certsSvc,
		scanner:   scan,
		hostwatch: hostWatch,
		uptime:    up,
		adminHost: api.Deps{Proxy: svc, Certs: certsSvc, Now: now}.AdminHostDomain,
		health:    newFleetHealth(dataDir, cfg.Apps, ctl, certsSvc, up, now, log).Report,
		now:       now, log: log, metrics: m,
	})
	m.RegisterFleetCache(fleetSvc.LiveCacheBytes)
	// Static sites: Load points every site's current link at its live version before nginx starts. Site events go
	// to notify directly (the Tee below is for proxy and certificate events). The sites service reads hosts through
	// svc.ListHosts, never under the proxy mutex, so SetOnApplied does not call it (Ruling 27). HTTPClient stays
	// nil: the service's own client ignores proxy environment variables.
	sitesSvc := sites.New(sites.Options{
		Store: st, Box: box, Audit: auditLog, Events: notifySvc, Metrics: m, Hosts: svc, Dir: sitesDir,
		GitHubBaseURL: "https://api.github.com", Version: version.Version, Now: now, Log: log,
	})
	if err := sitesSvc.Load(ctx); err != nil {
		log.Error("static sites: files could not be synchronised", "dir", sitesDir, "error", err)
	}
	// Apps: the checks run once every start-time file of the data folder exists (the permission fix covers them).
	// Load prepares the folders and removes stale health markers before nginx starts; Run (after nginx) starts the
	// apps. Outside apps mode the service answers apps_disabled and creates no folder. App events go to notify
	// directly, like site events. The runtime manager exists only with NPME_APPS=on.
	appsOK, appsReason, appsProt, self := appsMode(cfg, dataDir, runtimesDir, log)
	// P18: in apps mode nginx runs as its own user (uid and gid 199000, no capabilities), so a code execution in nginx
	// cannot read the database, the master key or the apps' data. The group of the PHP version folders (G) becomes the
	// nginx group: nginx serves their static files.
	appsGID := os.Getgid()
	if appsOK && cfg.Nginx {
		nginxuser.Enable()
		appsGID = nginxuser.GID
		log.Info("apps mode: nginx runs as its own user without capabilities", "uid", nginxuser.UID, "gid", nginxuser.GID)
	}
	var rt *runtimes.Manager
	if cfg.Apps {
		rt = runtimes.New(runtimes.Options{Dir: runtimesDir, Store: st, Arch: runtime.GOARCH, Version: version.Version, Now: now, Log: log})
	}
	// One build slot for app upload builds and git builds (P14 Ruling 12).
	slot := buildq.New()
	appsSvc := apps.New(apps.Options{
		Store: st, Box: box, Audit: auditLog, Events: notifySvc, Metrics: m, Hosts: svc, Runtimes: rt,
		Layout:    apps.Layout{AppsDir: appsDir, RunDir: runDir, RuntimesDir: runtimesDir, BuildsDir: buildsDir, GID: appsGID},
		Self:      self,
		AdminPort: adminPort, ReservedPorts: []int{cfg.HTTPPort, cfg.HTTPSPort, adminPort},
		Available: appsOK, Reason: appsReason, Protections: appsProt, BuildSlot: slot, Now: now, Log: log,
		RestoredDir: backup.PendingAppsPath(dataDir), // P18: app files of a restore, extracted by Load
	})
	if err := appsSvc.Load(ctx); err != nil {
		log.Error("apps: files could not be prepared", "dir", appsDir, "error", err)
	}
	// Git builds (P14): sandbox runs go through apps (RunBuild), the output into sites or apps (the handoff). Load
	// runs after sites and apps are loaded and before nginx starts (Ruling 29); Run starts after the apps. Build
	// events go to notify directly, like site and app events.
	gitsrc.InstallTransports(gitsrc.NewHTTPClient())
	buildsTmp := filepath.Join(buildsDir, ".tmp")
	gitClient := &gitsrc.Client{TmpDir: buildsTmp, Now: now}
	buildLogs := builds.NewLogStore(filepath.Join(buildsDir, "logs"), now)
	var buildRuntimes builds.Runtimes // a nil interface outside apps mode, never a nil *runtimes.Manager
	if rt != nil {
		buildRuntimes = rt
	}
	pipeline := &builds.Pipeline{
		Git: gitClient, Sandbox: buildSandbox{appsSvc}, Runtimes: buildRuntimes,
		Handoff: buildHandoff{sites: sitesSvc, apps: appsSvc, tmp: buildsTmp}, Logs: buildLogs,
		BuildsDir: buildsDir, GID: os.Getgid(), Now: now,
	}
	buildsSvc := builds.New(builds.Options{
		Store: st, Box: box, Audit: auditLog, Events: notifySvc, Metrics: m, Git: gitClient, Pipeline: pipeline, Slot: slot,
		Targets:   buildTargets{sites: sitesSvc, apps: appsSvc, appRepo: apps.NewRepo(st, box, now), db: st.DB, proxy: svc},
		Logs:      buildLogs,
		BuildsDir: buildsDir, Now: now, Log: log,
	})
	// Security scanning (P15): the hooks are set before buildsSvc.Load and before any service runs (the field
	// write is not synchronised).
	secSvc := security.New(security.Options{
		Store: st, Audit: auditLog, Events: notifySvc, Metrics: m,
		OSV:       osv.NewClient("https://api.osv.dev", "npme/"+version.Version),
		Targets:   secTargets{sites: sitesSvc, apps: appsSvc, sitesDir: sitesDir, appsDir: appsDir},
		ForcedOff: !cfg.SecurityScan, Now: now, Log: log,
	})
	sitesSvc.SetLockfileHook(secSvc)
	appsSvc.SetLockfileHook(secSvc)
	pipeline.Settings = buildsSvc.CurrentSettings
	sitesSvc.SetBeforeDelete(buildsSvc.BeforeTargetDelete)
	appsSvc.SetBeforeDelete(buildsSvc.BeforeTargetDelete)
	appsSvc.SetBuildGuard(buildsSvc.CancelForMemory)
	fleetChangeHooks(fleetSvc.Notices(), fleetSvc.StatusChanged, up, certsSvc, buildsSvc, scan, errs)
	if err := buildsSvc.Load(ctx); err != nil {
		log.Error("git builds: files could not be prepared", "dir", buildsDir, "error", err)
	}
	// Backups (P16a): the backup folder exists and the spool of an earlier run is gone before any request (an upload
	// spools there). A confirmed restore calls Restart: the main wait below ends this run like a stop, Run returns
	// ErrRestart and npme serve applies the restore before it calls Run again. Backup events go to notify directly.
	backupEng, err := BackupEngine(cfg, log)
	if err != nil {
		return err
	}
	backupEng.DB.AnalyticsEnabled = adb != nil
	if available, _, _ := appsSvc.Status(); available {
		backupEng.Apps = backupApps{appsSvc} // P18: app files in backups are read as the app uids
	}
	if err := prepareBackupDir(backupEng); err != nil {
		log.Error("backups: the backup folder cannot be prepared (check NPME_BACKUP_DIR)", "dir", backupEng.Paths.BackupDir, "error", err)
	}
	restart := make(chan struct{})
	var restartOnce sync.Once
	backupSvc := backup.NewService(backup.Options{
		Engine: backupEng, Store: st, Audit: auditLog, Events: notifySvc, Metrics: m, Box: box, Orphans: backupOrphans{appsSvc},
		Claimed: setup.Claimed,
		Restart: func() { restartOnce.Do(func() { close(restart) }) }, Now: now, Log: log,
	})
	// History import from an accesslog-collector: only with analytics storage (nil answers 503 analytics_unavailable).
	// Its Run stops with the producers, before the analytics writer, and wipes the unfinished day of a running job.
	var histSvc *histimport.Service
	if adb != nil {
		histSvc = histimport.New(histimport.Options{Deps: an.History(), Audit: auditLog, Now: now, Log: log,
			Hosts: func(ctx context.Context) (hosts.State, error) { return repo.LoadState(ctx, st.DB) }})
	}
	// Domain registration expiry through RDAP (outbound requests, only the registrable domain names). Its Run stops with
	// the producers: it publishes events, so it stops before the notify service.
	domainsSvc := domainexp.New(domainexp.Options{Store: st, Hosts: svc, Audit: auditLog, Events: notifySvc,
		Version: version.Version, Now: now, Log: log})
	// DNS management: zones and records of the DNS credentials used for it (Cloudflare API, on request only).
	// Host records carry this installation's ID (made once, never in backups); a legacy npme:local:<host> record counts
	// as its own only for one of its hosts.
	installationID, err := st.InstallationID(ctx)
	if err != nil {
		return fmt.Errorf("installation ID: %w", err)
	}
	dnsSvc := dnsmgmt.New(dnsmgmt.Options{Store: st, Creds: certsSvc, Audit: auditLog, Now: now, Log: log,
		InstallationID: installationID,
		HostIDs: func(ctx context.Context) (map[string]bool, error) {
			list, err := svc.ListHosts(ctx)
			if err != nil {
				return nil, err
			}
			ids := make(map[string]bool, len(list))
			for _, h := range list {
				ids[h.ID] = true
			}
			return ids, nil
		}})
	// Saved analytics filters (kv analytics.segments) and their alerts: local segments on this instance, fleet segments
	// (controller only) summed over the instances through the live fan-out of get-analytics-split. Its Run stops with
	// the producers: it publishes events, so it stops before the notify service.
	splitOp, _ := fleet.LiveOpByID("get-analytics-split")
	segmentsSvc := segments.New(segments.Options{Store: st, Audit: auditLog, Events: notifySvc, Settings: an.Settings,
		Split: func(ctx context.Context, f analytics.Filter) (analytics.Split, error) {
			q := an.Query()
			if q == nil {
				return analytics.Split{}, segments.ErrNoAnalytics
			}
			return q.Split(ctx, f, "")
		},
		Role: fleetSvc.Role,
		Fleet: func(ctx context.Context, sel string, query url.Values) []fleet.LiveEntry {
			// alerts need the instances' answers: they wait for them (fresh cached answers still count)
			return fleetSvc.Live(fleet.WithoutLiveBudget(ctx), splitOp, sel, splitOp.Path, query, nil,
				fleet.Caller{Actor: "saved filter alerts", Scopes: []authz.Scope{authz.ScopeAnalyticsRead}})
		},
		Name: fleetSvc.Name, Now: now, Log: log})
	// The error service turns reload and certificate events into system error rows; notify sends them.
	pub := events.Tee(notifySvc, errs)
	svc.SetEvents(pub)
	certsSvc.SetEvents(pub)
	svc.SetOnApplied(func(state hosts.State) {
		an.SetHosts(state)
		up.SetHosts(state)
		errs.SetHosts(state)
		scan.SetHosts(state)
	})
	an.Pipeline().SetUpstreamObserver(up.Tracker())
	// proxyHints: requests with a forwarding header from addresses no enabled proxy profile trusts (suggestions).
	proxyHints := analytics.NewProxyHints(now)
	observers := []analytics.RequestObserver{errs, scan, proxyHints, accessLogFile}
	if h := an.CSHistory(); h != nil {
		observers = append(observers, h) // requests refused by CrowdSec markers per host
	}
	an.Pipeline().SetRequestObservers(observers...)
	// System page: resource samples every 10 s, one averaged sample per minute in the analytics database
	var sysStore *sysstats.Store
	if adb != nil && an.Writer() != nil {
		sysStore = sysstats.NewStore(adb, an.Writer())
	}
	sysOpts := sysstats.Options{
		DataDir: dataDir, BackupDir: backupEng.Paths.BackupDir, Store: sysStore, Events: notifySvc, Log: log,
		Instance: func() string { return fleetSvc.Name(context.WithoutCancel(ctx)) },
		Queues: func() map[string]sysstats.QueueFill {
			q := map[string]sysstats.QueueFill{}
			n, c := an.QueueFill()
			q["analytics"] = sysstats.QueueFill{Len: n, Cap: c}
			n, c = notifySvc.QueueFill()
			q["notify"] = sysstats.QueueFill{Len: n, Cap: c}
			n, c = up.QueueFill()
			q["uptime"] = sysstats.QueueFill{Len: n, Cap: c}
			n, c = errs.QueueFill()
			q["errors"] = sysstats.QueueFill{Len: n, Cap: c}
			return q
		},
		Dropped: m.DroppedTotals,
		AppsSize: func(ctx context.Context) int64 {
			if ok, _, _ := appsSvc.Status(); !ok {
				return 0
			}
			n, _ := appsSvc.ForeignUsage(ctx, appsDir)
			return n
		},
	}
	if opts.StubStatusSocket != "" {
		sysOpts.NginxStatus = func(ctx context.Context) (int64, int64, int64, error) {
			return nginx.StubStatus(ctx, opts.StubStatusSocket, nginx.PIDFile(runDir))
		}
	}
	sysSampler := sysstats.New(sysOpts)
	m.RegisterErrorSpikes(errs.OpenSpikes)
	m.RegisterScannerBlocked(scan.ActiveCount)
	m.RegisterUptime(up.MetricsStates)
	m.RegisterSiteStorage(sitesSvc.StorageBytes)
	m.RegisterBuilds(buildsSvc.QueueLength, buildsSvc.PreviewCounts)
	m.RegisterSecurity(secSvc.FindingCounts, secSvc.LastSuccessSeconds)
	m.RegisterCrowdSec(csSvc.MetricsState)
	logUptimeReady(ctx, up, log)
	errSet, _ := errs.Settings()
	log.Info("error reporting ready", "storage", sink != nil, "spike_detection", errSet.SpikeDetection)
	scanSet, _ := scan.Settings()
	log.Info("scanner ready", "enabled", scanSet.Enabled, "active_blocks", scan.ActiveCount())
	log.Info("crowdsec ready", "state", csSvc.Status().State)
	logSitesReady(ctx, sitesSvc, log)
	logAppsReady(ctx, appsSvc, log)
	logBuildsReady(ctx, buildsSvc, appsSvc, log)
	logSecurityReady(ctx, secSvc, cfg.SecurityScan, log)
	log.Info("notifications ready", "time_zone", time.Now().Format("MST -07:00"), "tz", os.Getenv("TZ"))
	if !cfg.UpdateCheck {
		log.Info("update check is off (NPME_UPDATE_CHECK=off)")
	}
	// nginx loads the certificate files of every ready certificate: write them before nginx starts.
	if err := certsSvc.Sync(ctx); err != nil {
		return fmt.Errorf("write certificate files to %s: %w", certsDir, err)
	}

	// After the admin server and the admin, status and deploy sockets have shut down, the git builds stop first
	// (deferred, before st.Close): no new build starts, a running one is cancelled (waited for up to 15 s), then the
	// scheduler and the housekeeping end, all before the apps and sites they deploy into stop. Then the apps stop:
	// builds, extractions and deploys are cancelled, every app stops with its stop timeout, the app uids are swept,
	// then a running runtime install is cancelled. Then nginx, the Cloudflare refresh, the certificate
	// worker, the session sweeper and the fleet controller and member (they close the fleet connections) stop. Then the uptime service stops its checks and its writer stores the queued
	// records and publishes their events, then the other event producers stop (spike evaluation, scanner block worker,
	// which publishes an open aggregate, the sites release poller and upload URL sweeper, which cancel a running
	// release download, the apps supervisors, build queue and memory monitor, and the backup scheduler, which cancels a
	// running backup and removes its part file, and the access log history import, which wipes the unfinished day of a
	// running job), then the notification service
	// stores its queued events (the producers have stopped), then the access log and error log readers stop (nginx
	// sends no more lines), then the error service stores its held and buffered rows, then the analytics service,
	// whose writer stores the queued rows before the analytics database closes.
	bgCtx, bgCancel := context.WithCancel(context.WithoutCancel(ctx))
	upCtx, upCancel := context.WithCancel(context.WithoutCancel(ctx))
	prodCtx, prodCancel := context.WithCancel(context.WithoutCancel(ctx))
	notifyCtx, notifyCancel := context.WithCancel(context.WithoutCancel(ctx))
	serveCtx, serveCancel := context.WithCancel(context.WithoutCancel(ctx))
	storeCtx, storeCancel := context.WithCancel(context.WithoutCancel(ctx))
	anCtx, anCancel := context.WithCancel(context.WithoutCancel(ctx))
	buildsCtx, buildsCancel := context.WithCancel(context.WithoutCancel(ctx))
	var bg, buildsWG, upWG, prodWG, notifyWG, serveWG, storeWG, anWG sync.WaitGroup
	defer func() {
		// first (P14 Ruling 29): the four servers are shut down already; builds run through apps and sites. At most
		// buildsStopBudget (servers 5 s + builds 15 s + apps 65 s = 85 s of the 90 s stop grace); a build still running
		// then is cut off by stopApps (it cancels the app builds and extractions).
		bctx, bcancel := context.WithTimeout(context.WithoutCancel(ctx), buildsStopBudget)
		buildsSvc.Shutdown(bctx)
		buildsCancel()
		if !waitGroupCtx(bctx, &buildsWG) {
			log.Warn("builds: the build worker did not stop in time; stopping the apps anyway")
		}
		bcancel()
		stopApps(context.WithoutCancel(ctx), appsSvc, rt) // P13 Ruling 30
		bgCancel()
		bg.Wait()
		upCancel()
		upWG.Wait()
		prodCancel()
		prodWG.Wait()
		notifyCancel()
		notifyWG.Wait()
		serveCancel()
		serveWG.Wait()
		storeCancel()
		storeWG.Wait()
		anCancel()
		anWG.Wait()
	}()
	sessions := auth.NewSessions(st, now)
	loginIPs := auth.NewLoginIPs(st, now)
	notifyWG.Go(func() { notifySvc.Run(notifyCtx) })
	bg.Go(func() { sweepSessions(bgCtx, sessions, loginIPs, now, log) })
	bg.Go(func() { refreshAdminAccess(bgCtx, st, gate, log) })
	bg.Go(func() { oauthSvc.Run(bgCtx) })       // hourly prune; stops before notify (it publishes events)
	bg.Go(func() { csSvc.Run(bgCtx) })          // P16b Ruling 32: decision sync; stops before notify (it publishes events)
	bg.Go(func() { csSvc.RunAlerts(bgCtx) })    // P18: alert push of scanner blocks (unsent alerts are dropped at stop)
	bg.Go(func() { csSvc.RunProtected(bgCtx) }) // F6: deletes decisions of never-banned addresses at the LAPI
	// controller and member: they publish events, so they stop before notify; the end of bgCtx closes the fleet
	// WebSocket connections (the fleet socket server's Shutdown does not close hijacked connections)
	bg.Go(func() { fleetSvc.Run(bgCtx) })
	bg.Go(func() { hostWatch.Run(bgCtx) }) // hostname allow entries and instance URLs: at once, then every 5 minutes
	if blockNets != nil {
		bg.Go(func() { blockNets.Run(bgCtx) }) // range file writes and reloads, every 10 s at most
	}
	if uaFile != nil {
		bg.Go(func() { uaFile.Run(bgCtx) }) // user-agent file writes and reloads, every 2 s at most
	}
	if rlExempt != nil {
		bg.Go(func() { rlExempt.Run(bgCtx) }) // exempt file writes and reloads, every 10 s at most
	}
	bg.Go(func() { runLimits(bgCtx, limitsChanged, scan, svc, log) })
	bg.Go(func() { svc.RunResponses(bgCtx) })
	storeWG.Go(func() { accessLogFile.Run(storeCtx) }) // after the access log reader: the queued lines are written out
	anWG.Go(func() { an.Run(anCtx) })
	storeWG.Go(func() { errs.RunStore(storeCtx) })
	prodWG.Go(func() { errs.Run(prodCtx) })
	prodWG.Go(func() { scan.Run(prodCtx) })
	prodWG.Go(func() { sysSampler.Run(prodCtx) }) // publishes system.resource_high; stops before notify
	prodWG.Go(func() { sitesSvc.Run(prodCtx) })
	prodWG.Go(func() { backupSvc.Run(prodCtx) })
	prodWG.Go(func() { domainsSvc.Run(prodCtx) })
	prodWG.Go(func() { segmentsSvc.Run(prodCtx) })
	if histSvc != nil {
		prodWG.Go(func() { histSvc.Run(prodCtx) })
	}
	if cfg.Nginx {
		// Run prepares today's visitor salt first, so the socket reader does not create it.
		select {
		case <-an.Ready():
		case <-ctx.Done():
		case <-time.After(analyticsReadyTimeout):
			log.Warn("analytics: the visitor salt is not ready yet; the access log reader starts anyway")
		}
	}
	if cfg.Nginx && ctx.Err() == nil { // npme is stopping already: no socket, no nginx
		warnDgramQueue(log)
		// nginx sends the access log to this socket: bind it before nginx starts. Without it nginx still runs,
		// its log lines are dropped.
		if conn, err := listenDatagram(accessLogSocket, accessLogReadBuffer); err != nil {
			log.Error("access log socket: requests are not tracked and not counted (check NPME_RUN_DIR)",
				"socket", accessLogSocket, "error", err)
		} else {
			serveWG.Go(func() {
				an.Pipeline().Serve(serveCtx, conn)
				_ = os.Remove(accessLogSocket)
			})
		}
		// nginx sends its error log (level error) to this socket. Without it nginx still runs, the lines are dropped.
		if conn, err := listenDatagram(errorLogSocket, errorLogReadBuffer); err != nil {
			log.Error("error log socket: error causes are not detected (check NPME_RUN_DIR)",
				"socket", errorLogSocket, "error", err)
		} else {
			serveWG.Go(func() {
				errs.Serve(serveCtx, conn)
				_ = os.Remove(errorLogSocket)
			})
		}
		prepareNginxUser(runDir, nginxDir, certsDir, acmeDir, []string{accessLogSocket, errorLogSocket},
			[]string{blockDir, csBlockDir, captchaDir, appMarkerDir}, []string{blockNetFile, uaBlockFile, rlExemptFile}, log)
		applyErr := startNginx(ctx, bgCtx, &bg, svc, ctl, log)
		if ctx.Err() == nil {
			// the first apply after a restore tells the Backups page whether nginx took the restored config (Ruling I-1)
			warning, detail := nginxWarning(applyErr)
			if err := backup.NoteNginxOutcome(ctx, st, warning, detail); err != nil {
				log.Warn("restore: store the nginx result", "error", err)
			}
		}
		bg.Go(func() { proxy.RefreshCloudflare(bgCtx, svc, fetchCloudflare, 0, log) })
		bg.Go(func() { certsSvc.Run(bgCtx) })
	} else if !cfg.Nginx {
		log.Warn("NPME_NGINX=off: nginx is not started, only the admin API runs; certificates are not ordered or renewed")
	}
	if ctx.Err() == nil { // also with NPME_NGINX=off: the checks do not need nginx
		upWG.Go(func() { up.Run(upCtx) })
		// after startNginx (Ruling 14): nginx first, then the apps; also with NPME_NGINX=off
		prodWG.Go(func() { appsSvc.Run(prodCtx) })
		prodWG.Go(func() { secSvc.Run(prodCtx) })
		buildsWG.Go(func() { buildsSvc.Run(buildsCtx) }) // after the apps (Ruling 29)
	}

	registerMetrics(m, cfg, st, adb, certsSvc, ctl)
	// The work dir holds temporary copies of NPM databases only; New removes leftovers of a crash.
	importSvc := npmimport.New(npmimport.Deps{Proxy: svc, Certs: certsSvc, Audit: auditLog, WorkDir: filepath.Join(dataDir, "import"),
		ImportPath: cfg.ImportPath, Now: now, Log: log})
	checker := &wizard.Checker{ACMERoot: acmeDir, HTTPSAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.HTTPSPort)), Nginx: cfg.Nginx}
	checker.RemoveLeftoverProbes(log)
	deps := api.Deps{
		Store:    st,
		Users:    users,
		Setup:    setup,
		Sessions: sessions,
		Limiter:  auth.NewLoginLimiter(now),
		TOTP:     auth.NewTOTP(st, box, now),
		Passkeys: auth.NewPasskeys(st, users, now),
		Tokens:   tokens,
		SSO:      ssoSvc,
		OAuth:    oauthSvc,
		Audit:    auditLog,
		Proxy:    svc,
		Certs:    certsSvc,
		Nginx:    ctl,
		Import:   importSvc,
		Events:   notifySvc,
		Notify:   notifySvc,
		Uptime:   up,
		Domains:  domainsSvc,
		DNS:      dnsSvc,
		Segments: segmentsSvc,
		Errors:   errs,
		Scanner:  scan,
		CrowdSec: csSvc,
		Sites:    sitesSvc,
		Apps:     appsSvc,
		Runtimes: rt,
		Builds:   buildsSvc,
		Security: secSvc,
		Backups:  backupSvc,
		History:  histSvc,
		Fleet:    fleetSvc,
		// the fleet entries of the scanner allow list (fleet list on a controller, the copy on a managed instance)
		AllowSources:     fleetSvc.AllowSources,
		AllowHostSources: fleetSvc.AllowHostSources,
		LoginIPs:         loginIPs,
		Now:              now,
		Log:              log,

		ProxyHints:  proxyHints,
		System:      sysSampler,
		SystemStore: sysStore,

		BuildLogs: buildLogs, // the LogStore of buildsSvc
		Metrics:   m,

		CrowdSecAccessLogPath: accessLogFile.Path(), // shown in the CrowdSec settings

		AdminGate:  gate,
		AdminAllow: allow.CIDRs(),

		Checker:   checker,
		HTTPPort:  cfg.HTTPPort,
		HTTPSPort: cfg.HTTPSPort,
	}
	if adb != nil {
		deps.Analytics = an // without storage the analytics endpoints answer 503 analytics_unavailable
	}
	if access == adminnet.AccessLoopback {
		// Port 8081 only answers this machine: without a working admin host there is no way in from a browser.
		if ok, err := deps.AdminHostWorks(ctx); err != nil {
			log.Error("check the admin host", "error", err)
		} else if !ok {
			log.Warn("port 8081 is limited to this machine, but no admin host works (missing, disabled or its certificate " +
				"is not valid): run npme reset-admin --admin-port-only to open port 8081 for NPME_ADMIN_ALLOW again")
		}
	}
	apiHandler, humaAPI := api.New(deps)
	// Successful writes (REST, MCP and requests of the fleet controller) mark the cached lists they change; the
	// member sends them to the controller as changed notices.
	notices := fleetSvc.Notices()
	apiHandler = notices.Middleware(apiHandler)
	// a successful write of status pages or uptime monitors starts a status feed run in 2 s (controller only)
	apiHandler = fleet.StatusWrites(apiHandler, fleetSvc.StatusChanged)
	// a successful write on this instance ends the controller's own fresh live answers (fleet live cache)
	apiHandler = fleetSvc.LocalWrites(apiHandler)
	// requests of the fleet controller reach the REST API with the admin socket's body limit
	fleetSvc.SetAPI(bodyLimit(apiHandler))
	tools, err := mcpserver.BuildCatalog(humaAPI)
	if err != nil {
		return fmt.Errorf("mcp tools: %w", err)
	}
	// One handler for both listeners: they share its rate limiter.
	// OAuth access tokens count only on admin requests, for the resource <admin origin>/mcp (P16b Ruling 21).
	adminOrigin := func(r *http.Request) (string, bool) { return api.AdminOrigin(r.Context()) }
	mcpHandler := mcpserver.NewHandler(mcpserver.Options{API: apiHandler, Tools: tools, Tokens: deps.Tokens, Metrics: m, Log: log,
		OAuth: oauthSvc, Origin: adminOrigin, CORSOrigins: oauthSvc.CORSOrigins,
		// on a controller every tool except the fleet ones takes instance (through the fleet proxy)
		FleetController: func(ctx context.Context) bool {
			role, err := fleetSvc.Role(ctx)
			return err == nil && role == fleet.RoleController
		}})
	log.Info("MCP server ready", "path", "/mcp", "tools", len(tools))

	healthz := func(w http.ResponseWriter, r *http.Request) {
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
	}
	ui := webui.Handler()
	oauthHandler := oauthSvc.Handler(adminOrigin)
	// newMux builds the routes of one listener. NPME_METRICS_PUBLIC opens /metrics only on the admin port, where
	// the IP allowlist applies; through the admin socket (admin host) /metrics always needs metrics:read.
	newMux := func(metricsPublic bool) *http.ServeMux {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /healthz", healthz)
		mux.Handle("GET /metrics", api.MetricsAuth(deps, metricsPublic, headWithoutBody(m.Handler())))
		mux.Handle("/api/", bodyLimit(apiHandler))
		mux.Handle("/mcp", mcpHandler)
		// OAuth endpoints (P16b Ruling 12): they answer 404 without an admin request, so on the admin port.
		for _, p := range oauth.Paths {
			mux.Handle(p, oauthHandler)
		}
		mux.Handle("/", ui)
		return mux
	}

	// The gate (NPME_ADMIN_ALLOW, or only loopback by setting) applies to the admin port only, never to the socket.
	handler := securityHeaders(gate.Middleware(rejectProxied(withBaseURL(newMux(cfg.MetricsPublic))), func(w http.ResponseWriter, r *http.Request, a adminnet.Access) {
		if a == adminnet.AccessLoopback {
			writeProblem(w, api.Err(http.StatusForbidden, "admin_network_denied",
				"The admin port is limited to this machine.",
				"Open npme on your admin domain, or run: docker exec <container> npme reset-admin --admin-port-only"))
			return
		}
		writeProblem(w, api.Err(http.StatusForbidden, "admin_network_denied",
			"This address is not allowed to use the admin port.",
			"Connect from your local network or add your network to NPME_ADMIN_ALLOW."))
	}))

	srv := newHTTPServer(handler)
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	// The admin host in nginx proxies to this unix socket (plain HTTP). Only the same user (nginx) can connect, so
	// the IP allowlist does not apply here; the admin host's network policy and access list do. The socket also
	// listens with NPME_NGINX=off: nothing connects to it then.
	sockSrv := newHTTPServer(securityHeaders(rejectProxied(socketClientIP("admin socket", adminRequest(newMux(false))))))
	// Status hosts in nginx proxy to this socket: it serves only the public status pages.
	statusSrv := newHTTPServer(securityHeaders(up.StatusHandler()))
	// Hosts with a deploy endpoint proxy https://<domain>/api/deploy to this socket. Only a Bearer token counts there;
	// its failed attempts have their own limiter, so a broken CI never locks the admin login.
	deploySrv := newHTTPServer(securityHeaders(socketClientIP("deploy socket", notices.Middleware(api.DeployHandler(deps, auth.NewLoginLimiter(now))))))
	// CrowdSec captcha page and AppSec checks (P18 g3a): only nginx connects (sockets 0600 in RunDir).
	captchaSrv := newHTTPServer(csSvc.CaptchaHandler(nil))
	appsecSrv := newHTTPServer(csSvc.AppSecHandler(nil))
	// The admin host proxies /api/fleet/{pair,connect} to this socket (pairing and the WebSocket of the controller
	// and the peers); the SSH keys authenticate, failed attempts have their own limiter.
	fleetSrv := newHTTPServer(securityHeaders(socketClientIP("fleet socket", fleetSvc.Socket().Handler())))
	// Shutdown does not cancel running requests: end the live streams, so the shutdown is not stuck on them.
	if l := an.Live(); l != nil {
		srv.RegisterOnShutdown(l.Close)
		sockSrv.RegisterOnShutdown(l.Close)
	}
	srv.RegisterOnShutdown(appsSvc.Logs().Close)
	sockSrv.RegisterOnShutdown(appsSvc.Logs().Close)
	srv.RegisterOnShutdown(buildLogs.Close) // build log SSE streams
	sockSrv.RegisterOnShutdown(buildLogs.Close)
	ln, err := net.Listen("tcp", cfg.AdminListen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.AdminListen, err)
	}
	sockLn, err := listenUnixSocket(adminSocket)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("admin socket %s (check NPME_RUN_DIR): %w", adminSocket, err)
	}
	log.Info("admin server listening", "addr", ln.Addr().String(), "socket", adminSocket)

	errCh := make(chan error, 7) // one slot per server goroutine
	go func() { errCh <- srv.ServeTLS(ln, "", "") }()
	go func() { errCh <- sockSrv.Serve(sockLn) }()
	// Without the status socket npme runs on; status hosts then answer 502.
	if statusLn, err := listenUnixSocket(statusSocket); err != nil {
		log.Error("status socket: status pages are unavailable (check NPME_RUN_DIR)", "socket", statusSocket, "error", err)
	} else {
		go func() { errCh <- statusSrv.Serve(statusLn) }()
	}
	// Without the deploy socket npme runs on; deploys through /api/deploy then answer 502.
	if deployLn, err := listenUnixSocket(deploySocket); err != nil {
		log.Error("deploy endpoint unavailable (check NPME_RUN_DIR)", "socket", deploySocket, "error", err)
	} else {
		go func() { errCh <- deploySrv.Serve(deployLn) }()
	}
	// Without the captcha socket captcha pages answer 502; without the AppSec socket hosts with AppSec answer 500.
	if captchaLn, err := listenUnixSocket(captchaSocket); err != nil {
		log.Error("captcha socket: the CrowdSec captcha page is unavailable (check NPME_RUN_DIR)", "socket", captchaSocket, "error", err)
	} else {
		go func() { errCh <- captchaSrv.Serve(captchaLn) }()
	}
	if appsecLn, err := listenUnixSocket(appsecSocket); err != nil {
		log.Error("appsec socket: hosts with CrowdSec AppSec fail (check NPME_RUN_DIR)", "socket", appsecSocket, "error", err)
	} else {
		go func() { errCh <- appsecSrv.Serve(appsecLn) }()
	}
	// Without the fleet socket npme runs on; pairing and fleet connections then answer 502.
	if fleetLn, err := listenUnixSocket(fleetSocket); err != nil {
		log.Error("fleet socket: this instance cannot be paired or managed (check NPME_RUN_DIR)", "socket", fleetSocket, "error", err)
	} else {
		go func() { errCh <- fleetSrv.Serve(fleetLn) }()
	}
	if ready != nil {
		select {
		case ready <- ln.Addr().String():
		case <-ctx.Done():
		}
	}

	var serveErr error
	restarting := false
	select {
	case serveErr = <-errCh:
	case <-ctx.Done():
	case <-restart:
		restarting = true
		log.Info("npme restarts to apply a restore")
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var shutdownErrs []error
	for _, s := range []*http.Server{srv, sockSrv, statusSrv, deploySrv, captchaSrv, appsecSrv, fleetSrv} {
		if err := s.Shutdown(sctx); err != nil {
			_ = s.Close()
			shutdownErrs = append(shutdownErrs, fmt.Errorf("shutdown: %w", err))
		}
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	if restarting {
		// Shutdown closed the listeners in any case, so the next Run can bind again.
		if err := errors.Join(shutdownErrs...); err != nil {
			log.Warn("shutdown before the restart", "error", err)
		}
		return ErrRestart // the deferred shutdown runs first: every service stops, both databases close
	}
	return errors.Join(shutdownErrs...)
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

// listenUnixSocket prepares the socket directory, removes a stale socket file and listens on path with mode 0600.
// Closing the listener removes the file.
func listenUnixSocket(path string) (net.Listener, error) {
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
	// apps mode: nginx runs as its own user and connects through the nginx group (0660)
	if err := nginxuser.Grant(path, nginxuser.Socket); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// listenDatagram prepares the socket directory, removes a stale socket file and binds a unix datagram socket that
// nginx sends a log to (mode 0600, receive buffer rcvbuf bytes). The caller removes the file after closing.
func listenDatagram(path string, rcvbuf int) (*net.UnixConn, error) {
	if err := ensureSocketDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("remove stale socket: %w", err)
	}
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*net.UnixConn, error) {
		_ = conn.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fail(err)
	}
	if err := nginxuser.Grant(path, nginxuser.Socket); err != nil {
		return fail(err)
	}
	if err := conn.SetReadBuffer(rcvbuf); err != nil {
		return fail(err)
	}
	return conn, nil
}

// dgramQueueFile holds the Linux limit of datagrams queued on a unix socket (default 10, per network namespace).
const dgramQueueFile = "/proc/sys/net/unix/max_dgram_qlen"

// warnDgramQueue logs a warning when the kernel queues fewer than 512 datagrams on the access log socket: nginx
// drops access log lines it cannot send at once, so bursts would be missing from the analytics and metrics.
func warnDgramQueue(log *slog.Logger) {
	b, err := os.ReadFile(dgramQueueFile)
	if err != nil {
		return // not Linux, or /proc is not readable
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n >= 512 {
		return
	}
	log.Warn("the kernel queues only a few access log lines: nginx drops lines during request bursts, so they are "+
		"neither counted nor stored. Start the container with --sysctl net.unix.max_dgram_qlen=512 (see README)",
		"net.unix.max_dgram_qlen", n)
}

// logUptimeReady logs the stored monitors and whether ping checks can run; it warns when ping monitors exist
// that cannot run (Ruling 9: unprivileged ping sockets only).
func logUptimeReady(ctx context.Context, up *uptime.Service, log *slog.Logger) {
	icmp, detail := up.ICMP()
	list, err := up.ListMonitors(ctx, uptime.MonitorFilter{})
	if err != nil {
		log.Error("uptime: load monitors", "error", err)
		return
	}
	if icmp {
		log.Info("uptime ready", "monitors", len(list), "icmp", icmp)
	} else {
		log.Info("uptime ready", "monitors", len(list), "icmp", icmp, "icmp_detail", detail) // an OS error text
	}
	if !icmp && slices.ContainsFunc(list, func(v uptime.MonitorView) bool { return v.Type == uptime.TypePing }) {
		log.Warn(`ping monitors cannot run: start the container with --sysctl net.ipv4.ping_group_range="0 2147483647" (see README)`)
	}
}

// logSitesReady logs the stored sites, versions and their extracted size.
func logSitesReady(ctx context.Context, sitesSvc *sites.Service, log *slog.Logger) {
	list, err := sitesSvc.List(ctx)
	if err != nil {
		log.Error("static sites: load sites", "error", err)
		return
	}
	versions := 0
	for _, v := range list {
		versions += v.VersionsCount
	}
	log.Info("static sites ready", "sites", len(list), "versions", versions, "storage_bytes", sitesSvc.StorageBytes())
}

// appsMode runs the apps-mode checks at start; without NPME_APPS=on it does nothing. npme serve has dropped from
// root to the data owner before config.Load (Ruling 1): a non-root process holds capabilities only after that
// drop, so the drop is derived from the uid and the effective capabilities. The sandbox protections are probed and
// logged once. When apps can run, it limits the data permissions (Ruling 3), creates <data>/runtimes (0755) with
// .tmp (0700) and resolves the npme binary for npme sandbox-exec.
func appsMode(cfg config.Config, dataDir, runtimesDir string, log *slog.Logger) (ok bool, reason string, prot sandbox.Protections, self string) {
	if !cfg.Apps {
		return false, "", prot, ""
	}
	eff, _ := privdrop.EffectiveCaps() // 0 outside Linux
	var drop *privdrop.Result
	if os.Getuid() != 0 && eff != 0 {
		drop = &privdrop.Result{UID: os.Getuid(), GID: os.Getgid()}
		for _, c := range privdrop.AppCaps {
			if privdrop.HasCaps(eff, c) {
				drop.Caps = append(drop.Caps, c)
			}
		}
	}
	prot = sandbox.Probe()
	log.Info("apps sandbox", "landlock_abi", prot.LandlockABI, "fs", prot.FS, "net", prot.Net, "scope", prot.Scope,
		"seccomp", prot.Seccomp, "apparmor", prot.AppArmor,
		"memory_limit", prot.MemoryLimit)
	if ok, reason = appsAvailability(cfg, drop, eff, secretFiles(cfg), prot); !ok {
		return false, reason, prot, ""
	}
	if err := fixDataPerms(dataDir); err != nil {
		return false, fmt.Sprintf("the permissions in the data folder cannot be limited (%v): chown its content to %d:%d",
			err, drop.UID, drop.GID), prot, ""
	}
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{runtimesDir, 0o755}, {filepath.Join(runtimesDir, ".tmp"), 0o700}} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return false, "the runtimes folder cannot be created: " + err.Error(), prot, ""
		}
		if err := os.Chmod(d.path, d.mode); err != nil { // MkdirAll keeps the mode of an existing directory
			return false, "the runtimes folder cannot be created: " + err.Error(), prot, ""
		}
	}
	self, err := os.Executable()
	if err != nil {
		return false, "the npme binary cannot be found: " + err.Error(), prot, ""
	}
	return true, "", prot, self
}

// buildsStopBudget bounds the builds step of the shutdown (Shutdown of the builds service and its worker).
const buildsStopBudget = 15 * time.Second

// waitGroupCtx waits for wg until ctx ends; false when ctx ended first (the goroutines keep running).
func waitGroupCtx(ctx context.Context, wg *sync.WaitGroup) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}

// stopApps stops the apps (at most their 60 s stop timeout plus a margin) and then cancels a running runtime install.
func stopApps(ctx context.Context, appsSvc *apps.Service, rt *runtimes.Manager) {
	ctx, cancel := context.WithTimeout(ctx, appsShutdownTimeout)
	defer cancel()
	appsSvc.Shutdown(ctx)
	if rt != nil {
		rt.Shutdown(ctx)
	}
}

// logAppsReady logs the stored apps, how many of them start (desired state running with an active version) and
// whether apps are available; an unavailable apps mode is a warning with the reason.
func logAppsReady(ctx context.Context, appsSvc *apps.Service, log *slog.Logger) {
	available, reason, _ := appsSvc.Status()
	list, err := appsSvc.List(ctx)
	if err != nil {
		log.Error("apps: load apps", "error", err)
		return
	}
	running := 0
	for _, a := range list {
		if available && a.DesiredState == apps.DesiredRunning && a.ActiveVersionID != "" && a.StopReason == "" {
			running++
		}
	}
	level := slog.LevelInfo
	if reason != "" {
		level = slog.LevelWarn
	}
	log.Log(ctx, level, "apps ready", "apps", len(list), "running", running, "available", available, "reason", reason)
}

// appsFlags is the container setup apps mode needs (Ruling 1).
const appsFlags = "--user 0:0 --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN"

// appsAvailability says whether apps can run (Rulings 2 and 3) and, if not, why: NPME_APPS is off (no reason), npme
// was not started as root and dropped (drop nil), the effective capabilities eff lack one of privdrop.AppCaps, the
// container lacks no-new-privileges (every launch would fail), a secret file is readable by others, or /proc is
// mounted with hidepid (npme could not see, measure or stop the processes of apps). Hard links need no check: the
// app seccomp filter denies them on every host (Ruling T9-4b).
func appsAvailability(cfg config.Config, drop *privdrop.Result, eff uint64, secretFiles []string, prot sandbox.Protections) (bool, string) {
	if !cfg.Apps {
		return false, ""
	}
	if drop == nil {
		return false, "npme was not started as root: apps need the container flags " + appsFlags + " (see README → Apps)"
	}
	var missing, flags []string
	for _, c := range []struct {
		cap  privdrop.Cap
		name string
	}{{privdrop.CapSetUID, "SETUID"}, {privdrop.CapSetGID, "SETGID"}, {privdrop.CapKill, "KILL"}, {privdrop.CapChown, "CHOWN"}} {
		if !privdrop.HasCaps(eff, c.cap) {
			missing = append(missing, c.name)
			flags = append(flags, "--cap-add "+c.name)
		}
	}
	if len(missing) > 0 {
		return false, "the container lacks the capabilities " + strings.Join(missing, ", ") + ": add " + strings.Join(flags, " ") +
			" (see README → Apps)"
	}
	if !prot.NoNewPrivs {
		return false, "apps need the container flag --security-opt no-new-privileges (see README → Apps)"
	}
	for _, f := range secretFiles {
		if fi, err := os.Stat(f); err == nil && fi.Mode().Perm()&0o004 != 0 {
			return false, fmt.Sprintf("the secret file %s is readable by every user, also by apps: chmod 400 %s and chown it to %d:%d",
				f, f, drop.UID, drop.GID)
		}
	}
	if mi, err := os.ReadFile("/proc/self/mountinfo"); err == nil && procHidepid(mi) {
		return false, "/proc is mounted with hidepid: npme cannot see the processes of apps. Start the container without hidepid on /proc."
	}
	return true, ""
}

// procHidepid reports whether /proc is mounted with a hidepid option that hides the processes of other users
// (mountinfo = /proc/self/mountinfo: field 5 is the mount point, field 6 the mount options, the fields after "-"
// are file system type, source and super options).
func procHidepid(mountinfo []byte) bool {
	for line := range strings.Lines(string(mountinfo)) {
		f := strings.Fields(line)
		sep := slices.Index(f, "-")
		if sep < 6 || len(f) < sep+4 || f[4] != "/proc" || f[sep+1] != "proc" {
			continue
		}
		for _, o := range strings.Split(f[5]+","+f[sep+3], ",") {
			switch o {
			case "hidepid=1", "hidepid=2", "hidepid=4", "hidepid=noaccess", "hidepid=invisible", "hidepid=ptraceable":
				return true
			}
		}
	}
	return false
}

// fixDataPerms limits the data folder in apps mode (Ruling 3): <data> becomes 0711 (traverse only), sites and
// runtimes 0755 (public content and runtime binaries), apps and builds 0711 (P14: build uids pass through to their
// workspaces), and every other direct child loses its "other" bits (not recursive). Symlinks are left alone.
func fixDataPerms(dataDir string) error {
	if err := os.Chmod(dataDir, 0o711); err != nil {
		return err
	}
	ents, err := os.ReadDir(dataDir)
	if err != nil {
		return err
	}
	fixed := map[string]fs.FileMode{"sites": 0o755, "runtimes": 0o755, "apps": 0o711, "builds": 0o711}
	var errs []error
	for _, e := range ents {
		p := filepath.Join(dataDir, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		mode := fi.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
		want := mode &^ 0o007
		if m, ok := fixed[e.Name()]; ok && fi.IsDir() {
			want = m
		}
		if want != mode {
			errs = append(errs, os.Chmod(p, want))
		}
	}
	return errors.Join(errs...)
}

// secretFiles returns the secret files npme was given (master key, database DSN, MaxMind license key).
func secretFiles(cfg config.Config) []string {
	var out []string
	for _, f := range []string{cfg.MasterKeyFile, os.Getenv("NPME_DB_DSN_FILE"), os.Getenv("NPME_MAXMIND_LICENSE_KEY_FILE")} {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

// headWithoutBody answers HEAD with 200 and no body. promhttp would encode every metric family and log one
// warning per family when HTTP/2 discards the body of a HEAD response.
func headWithoutBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// AnalyticsDSN is the analytics database of cfg: <data>/analytics.db on SQLite, the config database on PostgreSQL.
func AnalyticsDSN(cfg config.Config) string {
	if cfg.DBDriver != config.DriverSQLite {
		return cfg.DBDSN
	}
	dir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		dir = cfg.DataDir
	}
	return "file:" + filepath.Join(dir, "analytics.db")
}

// BackupEngine is the backup engine of cfg, used by Run, npme backup and npme restore: data folder, backup folder
// (<data>/backups when cfg.BackupDir is empty), both databases and the master key text. AnalyticsEnabled follows
// NPME_ANALYTICS; Run also turns it off when the analytics database cannot be opened.
func BackupEngine(cfg config.Config, log *slog.Logger) (*backup.Engine, error) {
	secret, err := secretbox.LoadMasterSecret(cfg)
	if err != nil {
		return nil, err
	}
	dataDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("NPME_DATA_DIR: %w", err)
	}
	dir := cfg.BackupDir
	if dir == "" {
		dir = filepath.Join(dataDir, "backups")
	}
	return &backup.Engine{
		Paths:     backup.Paths{DataDir: dataDir, BackupDir: dir},
		DB:        backup.DBConfig{Driver: cfg.DBDriver, DSN: cfg.DBDSN, AnalyticsDSN: AnalyticsDSN(cfg), AnalyticsEnabled: cfg.Analytics},
		MasterKey: secret,
		Log:       log,
	}, nil
}

// BackupAppFiles returns the reader of app files for npme backup --apps (P18): nil and the reason when apps cannot
// run (apps mode off, or a missing container flag). It checks like npme serve, without changing the data folder.
func BackupAppFiles(cfg config.Config, log *slog.Logger) (backup.AppFiles, string) {
	if !cfg.Apps {
		return nil, "apps mode is off (NPME_APPS)"
	}
	dataDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, err.Error()
	}
	runDir, err := filepath.Abs(cfg.RunDir)
	if err != nil {
		return nil, err.Error()
	}
	eff, _ := privdrop.EffectiveCaps()
	var drop *privdrop.Result
	if os.Getuid() != 0 && eff != 0 {
		drop = &privdrop.Result{UID: os.Getuid(), GID: os.Getgid()}
	}
	if ok, reason := appsAvailability(cfg, drop, eff, secretFiles(cfg), sandbox.Probe()); !ok {
		return nil, reason
	}
	self, err := os.Executable()
	if err != nil {
		return nil, "the npme binary cannot be found: " + err.Error()
	}
	r := &apps.Runner{Self: self, Log: log, Layout: apps.Layout{AppsDir: filepath.Join(dataDir, "apps"), RunDir: runDir,
		RuntimesDir: filepath.Join(dataDir, "runtimes"), BuildsDir: filepath.Join(dataDir, "builds"), GID: os.Getgid()}}
	return cliAppFiles{r}, ""
}

// cliAppFiles packs app folders through a Runner (npme backup --apps runs next to npme serve, without its service).
type cliAppFiles struct{ r *apps.Runner }

func (c cliAppFiles) Pack(ctx context.Context, appID string, uid int, dir, target string, w, notes io.Writer) error {
	return apps.PackFolderWith(ctx, c.r, appID, uid, dir, target, w, notes)
}

// prepareBackupDir creates the backup folder and its spool folder .tmp (both 0700; .tmp holds plaintext table data
// while a backup runs) and removes the spool files and part files an earlier run left. The mode of a backup folder
// that already exists is the owner's choice (backups are encrypted; it may be a share npme does not own): only a
// folder npme creates and .tmp are set to 0700.
func prepareBackupDir(e *backup.Engine) error {
	dirs := []string{filepath.Join(e.Paths.BackupDir, ".tmp")}
	if _, err := os.Stat(e.Paths.BackupDir); errors.Is(err, fs.ErrNotExist) {
		dirs = append(dirs, e.Paths.BackupDir)
	}
	if err := os.MkdirAll(dirs[0], 0o700); err != nil {
		return err
	}
	for _, dir := range dirs { // MkdirAll keeps the mode of an existing directory and applies the umask
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	return e.CleanTmp()
}

// openAnalytics opens the analytics database (unless NPME_ANALYTICS=off) and builds the analytics service. If
// the database or the stored analytics settings cannot be loaded, it logs the error and returns a service
// without storage (db nil): the proxy never stops because of analytics, and the metrics still count. The GeoIP
// readers (nil without storage) are closed by the caller after the database.
func openAnalytics(ctx context.Context, cfg config.Config, dataDir string, st *store.Store, auditLog *audit.Logger,
	m *metrics.Metrics, log *slog.Logger) (*analytics.Service, *analytics.DB, *analytics.GeoIP) {
	metricsOnly := func() (*analytics.Service, *analytics.DB, *analytics.GeoIP) {
		an, err := analytics.NewService(ctx, analytics.Options{Metrics: m, Log: log}) // fails only on the config store
		if err != nil {
			panic(err)
		}
		return an, nil, nil
	}
	if !cfg.Analytics {
		log.Warn("NPME_ANALYTICS=off: requests are not stored, only the metrics count them")
		return metricsOnly()
	}
	adb, err := analytics.Open(ctx, cfg.DBDriver, AnalyticsDSN(cfg))
	if err != nil {
		log.Error("the analytics database cannot be opened: requests are not stored, only the metrics count them", "error", err)
		return metricsOnly()
	}

	geoDir := filepath.Join(dataDir, "geoip")
	if err := os.MkdirAll(geoDir, 0o700); err == nil {
		err = os.Chmod(geoDir, 0o700) // MkdirAll keeps the mode of an existing directory
		if err != nil {
			log.Error("GeoIP directory", "dir", geoDir, "error", err)
		}
	} else {
		log.Error("GeoIP directory", "dir", geoDir, "error", err)
	}
	var updater *analytics.GeoUpdater
	switch {
	case !cfg.GeoIP:
		log.Info("NPME_GEOIP=off: GeoIP databases are not downloaded; existing files are used", "dir", geoDir)
	case cfg.MaxMindAccountID != "":
		log.Info("GeoIP databases: MaxMind GeoLite2", "dir", geoDir)
	default:
		log.Info("GeoIP databases: DB-IP Lite (IP geolocation by DB-IP, https://db-ip.com, CC BY 4.0)", "dir", geoDir)
	}
	if cfg.GeoIP {
		updater = &analytics.GeoUpdater{Dir: geoDir, Log: log, MaxMindAccount: cfg.MaxMindAccountID, MaxMindKey: cfg.MaxMindLicenseKey}
	}
	geo := analytics.NewGeoIP()
	an, err := analytics.NewService(ctx, analytics.Options{
		DB: adb, Config: st, Audit: auditLog, Metrics: m,
		GeoIP: geo, GeoUpdater: updater, GeoDir: geoDir, Log: log,
	})
	if err != nil {
		_ = adb.Close()
		_ = geo.Close()
		log.Error("analytics cannot start: requests are not stored, only the metrics count them", "error", err)
		return metricsOnly()
	}
	return an, adb, geo
}

// registerMetrics adds the scrape-time metrics: certificate expiry, nginx state and database sizes.
func registerMetrics(m *metrics.Metrics, cfg config.Config, st *store.Store, adb *analytics.DB, certsSvc *certs.Service, ctl *nginx.Controller) {
	m.RegisterCertExpiry(func(ctx context.Context) ([]metrics.CertExpiry, error) {
		list, err := certsSvc.ListCertificates(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]metrics.CertExpiry, 0, len(list))
		for _, c := range list {
			if c.Ready() && !c.NotAfter.IsZero() {
				out = append(out, metrics.CertExpiry{ID: c.ID, Name: c.Name, NotAfter: c.NotAfter})
			}
		}
		return out, nil
	})
	m.RegisterNginxUp(func() bool { return ctl != nil && ctl.Supervisor.Status().Running })
	m.RegisterDBSize(func(ctx context.Context) (map[string]int64, error) {
		sizes := map[string]int64{}
		var errs []error
		if n, err := configDBSize(ctx, cfg, st); err != nil {
			errs = append(errs, fmt.Errorf("config database: %w", err))
		} else {
			sizes["config"] = n
		}
		if adb != nil {
			if n, err := adb.SizeBytes(ctx); err != nil {
				errs = append(errs, fmt.Errorf("analytics database: %w", err))
			} else {
				sizes["analytics"] = n
			}
		}
		return sizes, errors.Join(errs...)
	})
}

// configDBSize returns the size of the config database: the SQLite file plus its WAL, or pg_database_size.
func configDBSize(ctx context.Context, cfg config.Config, st *store.Store) (int64, error) {
	if cfg.DBDriver == config.DriverPostgres {
		var n int64
		err := st.DB.QueryRowContext(ctx, "SELECT pg_database_size(current_database())").Scan(&n)
		return n, err
	}
	p := strings.TrimPrefix(cfg.DBDSN, "file:")
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	var total int64
	for _, f := range []string{p, p + "-wal"} {
		fi, err := os.Stat(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		total += fi.Size()
	}
	return total, nil
}

// refreshAdminAccess re-reads the admin port access every 30 s, so npme reset-admin (another process) takes effect
// without a restart. It logs only changes. A read that started before a PUT of the setting can set the old mode
// again for up to 30 s, until the next read. This is harmless both ways: an old network mode still applies
// NPME_ADMIN_ALLOW (as before the PUT), and an old loopback mode keeps the client of the PUT in (it came through the
// admin host or from this machine). A database error keeps the current mode (logged once until a read
// works again); an invalid stored value means network, so a broken value never locks the admin out.
func refreshAdminAccess(ctx context.Context, st *store.Store, gate *adminnet.Gate, log *slog.Logger) {
	t := time.NewTicker(adminAccessRefresh)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a, err := adminnet.LoadAccess(ctx, st)
		if err != nil && ctx.Err() == nil && !failing {
			log.Error("read the admin port access setting", "error", err)
		}
		failing = err != nil
		if a == "" || a == gate.Access() {
			continue
		}
		gate.Set(a)
		if a == adminnet.AccessLoopback {
			log.Info("admin port limited to this machine (setting)")
		} else {
			log.Info("admin port accepts NPME_ADMIN_ALLOW again (setting)")
		}
	}
}

// sweepSessions deletes expired and idle sessions and login addresses unseen for 365 days at start and then every hour until ctx ends.
func sweepSessions(ctx context.Context, sessions *auth.Sessions, loginIPs *auth.LoginIPs, now func() time.Time, log *slog.Logger) {
	t := time.NewTicker(sessionSweepInterval)
	defer t.Stop()
	for {
		if n, err := sessions.DeleteExpired(ctx); err != nil {
			if ctx.Err() == nil {
				log.Error("delete expired sessions", "error", err)
			}
		} else if n > 0 {
			log.Debug("deleted expired sessions", "count", n)
		}
		if n, err := loginIPs.Prune(ctx, now().AddDate(0, 0, -365)); err != nil {
			if ctx.Err() == nil {
				log.Error("prune login addresses", "error", err)
			}
		} else if n > 0 {
			log.Debug("pruned login addresses", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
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
	if nginxuser.Enabled() {
		// apps mode: nginx runs as its own user and reaches the socket through the nginx group (0710; also the run
		// folder above it)
		if err := nginxuser.Grant(filepath.Dir(dir), nginxuser.Traverse); err != nil {
			return err
		}
		return nginxuser.Grant(dir, nginxuser.Traverse)
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// socketClientIP takes the client address from X-Real-IP, which the admin host in nginx always sets: requests on
// the unix socket have no peer address. A missing or invalid header is answered with 400 naming socket.
func socketClientIP(socket string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vals := r.Header.Values("X-Real-IP")
		var ip netip.Addr
		err := errors.New("missing")
		if len(vals) == 1 {
			ip, err = netip.ParseAddr(strings.TrimSpace(vals[0]))
		}
		if err != nil {
			writeProblem(w, api.Err(http.StatusBadRequest, "bad_client_ip",
				"The request on the "+socket+" has no valid X-Real-IP header.",
				"Reach the "+socket+" only through nginx."))
			return
		}
		r.RemoteAddr = net.JoinHostPort(ip.WithZone("").String(), "0")
		next.ServeHTTP(w, r)
	})
}

// adminRequest marks a request on the admin socket as a request through the admin host (api.WithAdminRequest):
// host = the request host (nginx $host) without port, origin = "https://" + X-Forwarded-Host (nginx $http_host,
// keeps a published port other than 443; ":443" is dropped, so the issuer and resource strings have one form) when
// its hostname equals host, else "https://<host>". Only the socket chain uses it: on the admin port X-Forwarded-Host
// is never read.
func adminRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostnameOf(r.Host)
		if host != "" {
			origin := "https://" + host
			if fh := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))); fh != "" && hostnameOf(fh) == host && validPort(fh) {
				origin = "https://" + strings.TrimSuffix(fh, ":443")
			}
			r = r.WithContext(api.WithAdminRequest(r.Context(), host, origin))
		}
		next.ServeHTTP(w, r)
	})
}

// withBaseURL sets api.WithBaseURL to "https://" + the request host on the admin port, so one-time upload URLs
// point at the address the client used. An invalid host sets nothing (the URL then is a path only).
func withBaseURL(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if validHostPort(r.Host) {
			r = r.WithContext(api.WithBaseURL(r.Context(), "https://"+r.Host))
		}
		next.ServeHTTP(w, r)
	})
}

// validHostPort reports whether hp is a plain "host[:port]": a host name or IP address, no user, path, query or
// fragment, and a port from 1 to 65535 if any.
func validHostPort(hp string) bool {
	if hp == "" || !validPort(hp) {
		return false
	}
	u, err := url.Parse("https://" + hp)
	return err == nil && u.Host == hp && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" &&
		u.Hostname() != ""
}

// hostnameOf returns the lowercased host of "host[:port]" without port and IPv6 brackets.
func hostnameOf(hostport string) string {
	h := hostport
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"))
}

// validPort reports whether the port of "host[:port]", if any, is a number from 1 to 65535.
func validPort(hostport string) bool {
	_, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return true // no port
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == port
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
// nginx starts as soon as a change through the API has activated a config. It returns the error of the apply.
func startNginx(ctx, bgCtx context.Context, bg *sync.WaitGroup, svc *proxy.Service, ctl *nginx.Controller, log *slog.Logger) error {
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
	return applyErr
}

// nginxWarning is the restore warning for the outcome of an nginx apply: nginx_config_invalid (with nginx's output)
// when nginx rejected the configuration, nginx_reload_failed when it did not load it, empty after a success.
func nginxWarning(err error) (warning, detail string) {
	var testErr *nginx.TestError
	switch {
	case err == nil:
		return "", ""
	case errors.As(err, &testErr):
		return "nginx_config_invalid", testErr.Output
	case errors.Is(err, proxy.ErrActivateFailed):
		return "nginx_reload_failed", ""
	}
	return "internal_error", err.Error() // not nginx: a database or render error of the apply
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
// marks all /api/ responses as not cacheable. The uploads (api.IsUploadPath) have their own limit, set by their
// handlers: archives (NPM import, site and app versions, upload URLs) 256 MiB, backups 8 GiB, the config import 4 MiB.
// Their fleet proxy form (/api/v1/fleet/instances/<id>/api/v1/<upload path>) gets the same limit from the proxy.
func bodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			if api.IsUploadPath(r.Method, r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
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

// securityHeaders sets the headers every admin response carries (API, UI, docs, metrics, errors).
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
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

// backupApps reads app folders for backups through the apps service (P18).
type backupApps struct{ s *apps.Service }

func (b backupApps) Pack(ctx context.Context, appID string, uid int, dir, target string, w, notes io.Writer) error {
	return b.s.PackFolder(ctx, appID, uid, dir, target, w, notes)
}

// backupOrphans measures and removes the app folders a restore moved aside as the app uids (P18).
type backupOrphans struct{ s *apps.Service }

func (b backupOrphans) Usage(ctx context.Context, root string) (int64, bool) {
	return b.s.ForeignUsage(ctx, root)
}
func (b backupOrphans) Remove(ctx context.Context, root string) error {
	return b.s.RemoveForeign(ctx, root)
}

// runLimits re-renders nginx with the global DoS defaults in use (scanner rule request_rate) after every change of
// them until ctx ends. A config nginx rejects keeps the old one (proxy.Service.SetLimits) and is logged.
func runLimits(ctx context.Context, changed <-chan struct{}, scan *scanner.Service, svc *proxy.Service, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
		if err := svc.SetLimits(ctx, scan.EffectiveSettings().RequestRate.Limits()); err != nil && ctx.Err() == nil {
			log.Error("rate limits: nginx did not take the new limits; the old ones stay", "error", err)
		}
	}
}
