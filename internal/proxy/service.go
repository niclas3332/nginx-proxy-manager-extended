// Package proxy is the service every host, access list, network and proxy profile change goes through:
// validate, write in a transaction, render and test the config, commit, activate, audit.
package proxy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// bcryptCost is low on purpose: nginx checks the hash on every request with basic auth, inside its event loop.
const bcryptCost = 5

// MaxHashCost is the highest bcrypt cost of a password hash that an import may store: the cost npme uses itself.
// A higher cost would block an nginx worker on every request with basic auth.
const MaxHashCost = bcryptCost

var bcryptHashRe = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)

// CheckHash checks an imported bcrypt hash: well-formed and a cost of at most MaxHashCost. The error text never
// contains the hash.
func CheckHash(h string) error {
	cost, err := bcrypt.Cost([]byte(h))
	if err != nil || !bcryptHashRe.MatchString(h) {
		return errors.New("is not a bcrypt hash")
	}
	if cost > MaxHashCost {
		return fmt.Errorf("has bcrypt cost %d; npme accepts at most %d, because nginx checks the hash on every request", cost, MaxHashCost)
	}
	return nil
}

// ErrActivateFailed is wrapped when the change is committed but activating the new config failed.
// The database is then ahead of nginx; the next successful apply catches up.
var ErrActivateFailed = errors.New("config committed but activation failed")

// Applier renders a state into a tested, not yet active config.
type Applier interface {
	Prepare(ctx context.Context, st hosts.State) (Pending, error)
	// RedactedDiff is the config diff between two states with every snippet hidden.
	RedactedDiff(before, after hosts.State) (string, error)
}

// Pending is a prepared config.
type Pending interface {
	Diff() string
	Activate() error
	Discard()
}

// Actor is who makes a change.
type Actor struct {
	Principal authz.Principal
	IP        string
	// HideSnippets: the returned diff is computed from renders with snippets hidden (caller lacks hosts:snippets).
	HideSnippets bool
}

// Result is the outcome of a mutation. Diff is the unified config diff (empty if nothing changed).
type Result[T any] struct {
	Item   T
	Diff   string
	DryRun bool
}

type nginxApplier struct{ c *nginx.Controller }

// NginxApplier adapts an nginx.Controller to Applier.
func NginxApplier(c *nginx.Controller) Applier { return nginxApplier{c} }

func (a nginxApplier) RedactedDiff(before, after hosts.State) (string, error) {
	return a.c.RedactedDiff(before, after)
}

func (a nginxApplier) Prepare(ctx context.Context, st hosts.State) (Pending, error) {
	p, err := a.c.Prepare(ctx, st)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// PortUnavailableError: a stream port that nginx does not listen on yet cannot be opened.
type PortUnavailableError struct {
	Port  int
	Proto string // tcp or udp
	Err   error
}

func (e *PortUnavailableError) Error() string {
	return fmt.Sprintf("port %d/%s cannot be opened: %v", e.Port, e.Proto, e.Err)
}

func (e *PortUnavailableError) Unwrap() error { return e.Err }

// Service serializes all mutations with one mutex.
type Service struct {
	s         *store.Store
	repo      *hosts.Repo
	ap        Applier
	audit     *audit.Logger
	reserved  []int
	adminPort int // 0 = unknown, no check
	httpsPort int // 0 = unknown: a UDP stream on it is refused as reserved (invalid_input) only
	log       *slog.Logger
	mu        sync.Mutex
	listening map[string]bool // stream listens ("tcp/53") of the last config that was activated; guarded by mu
	onApplied func(hosts.State)
	ev        events.Publisher
	limits    nginx.Limits // the global DoS defaults every render uses (SetLimits); guarded by mu
	// the answers to blocked addresses and limited requests (responses.go): resp is the instance setting and
	// respRendered the answers of the last render (both guarded by mu); respFleet is the fleet default of a managed
	// instance with its controller's name (guarded by respMu, a leaf lock)
	resp           hosts.ResponseSettings
	respRendered   hosts.Responses
	respMu         sync.Mutex
	respFleet      *hosts.Responses
	respController string
	respSignal     chan struct{} // SetFleetResponses → RunResponses
	// fleet hooks (fleet.go)
	fleetMu       sync.RWMutex
	managed       func(ctx context.Context, kind, id string) bool
	deleteGuard   func(ctx context.Context, kind, id string) error
	onShareChange func()
}

// NewService: reserved are ports a stream host may not listen on, nor forward to on this machine (HTTP, HTTPS
// and admin port).
func NewService(s *store.Store, repo *hosts.Repo, ap Applier, a *audit.Logger, reserved []int) *Service {
	return &Service{s: s, repo: repo, ap: ap, audit: a, reserved: slices.Clone(reserved), log: slog.Default(), ev: events.Nop{},
		resp: hosts.DefaultResponseSettings(), respSignal: make(chan struct{}, 1)}
}

// SetLogger sets the logger (default slog.Default()). Call it before the service is used.
func (s *Service) SetLogger(l *slog.Logger) { s.log = l }

// SetEvents sets the publisher of nginx.reload_failed events (default events.Nop). Call it before the service is used.
func (s *Service) SetEvents(p events.Publisher) { s.ev = p }

// reloadFailed raises nginx.reload_failed for a change (action) that nginx did not load; stage is render (the
// config could not be rendered), config_test (nginx -t rejected the config) or reload (the activation failed). The text carries no nginx output: an error
// line can quote snippet text and notifications leave the instance.
func (s *Service) reloadFailed(action, stage string, hostIDs []string) {
	s.ev.Publish(events.Event{
		Type:    events.NginxReloadFailed,
		Key:     "nginx",
		Title:   "nginx did not load the configuration",
		Message: "nginx did not load the new configuration (" + action + "). Open Settings \u2192 nginx for the error.",
		HostIDs: hostIDs,
		Fields:  map[string]string{"action": action, "stage": stage},
		Path:    "/settings",
	})
}

// SetAdminPort sets the admin port a stream host may not forward to on this machine. Call it before the service is used.
func (s *Service) SetAdminPort(p int) { s.adminPort = p }

// SetHTTPSPort sets nginx's HTTPS port: a UDP stream on it is refused as *PortUnavailableError (HTTP/3 uses the UDP
// side). Call it before the service is used.
func (s *Service) SetHTTPSPort(p int) { s.httpsPort = p }

// SetOnApplied sets fn, which gets the stored state after every committed change and every Apply, after the
// activation attempt (also when it failed: the database is the truth for domains and privacy). It is not called
// for dry runs or when the config test fails. fn runs under the service mutex and must not block. Call it before
// the service is used.
func (s *Service) SetOnApplied(fn func(hosts.State)) { s.onApplied = fn }

// applied calls the onApplied hook. Callers hold s.mu.
func (s *Service) applied(st hosts.State) {
	s.respRendered = resolvedResponses(st.Responses, st.Sites)
	if s.onApplied != nil {
		s.onApplied(st)
	}
}

// errNoChange is returned by a mutation function that has nothing to do: no render, no audit.
var errNoChange = errors.New("no change")

// change describes what a mutation did, for the audit log.
type change struct {
	action, kind, id string
	before, after    any // nil = does not exist
}

// run executes fn in a transaction, renders and tests the resulting state, and commits and activates unless dryRun.
func (s *Service) run(ctx context.Context, a Actor, dryRun bool, fn func(tx *sql.Tx) (change, error)) (string, error) {
	return s.runMany(ctx, a, dryRun, func(tx *sql.Tx) ([]change, error) {
		ch, err := fn(tx)
		if err != nil {
			return nil, err
		}
		return []change{ch}, nil
	})
}

// runMany is run for a mutation with several changes: one transaction, one render and test, one commit and
// activation. Every change is recorded after the commit.
func (s *Service) runMany(ctx context.Context, a Actor, dryRun bool, fn func(tx *sql.Tx) ([]change, error)) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit

	before, err := s.repo.ListHosts(ctx, tx)
	if err != nil {
		return "", err
	}
	var stateBefore hosts.State
	if a.HideSnippets {
		if stateBefore, err = s.loadState(ctx, tx); err != nil {
			return "", err
		}
	}
	chs, err := fn(tx)
	if errors.Is(err, errNoChange) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	st, err := s.loadState(ctx, tx)
	if err != nil {
		return "", err
	}
	if err := s.probeStreamPorts(st.Hosts, before); err != nil {
		return "", err
	}
	p, err := s.ap.Prepare(ctx, st)
	if err != nil {
		return "", err
	}
	diff := p.Diff()
	if a.HideSnippets {
		if diff, err = s.ap.RedactedDiff(stateBefore, st); err != nil {
			p.Discard()
			return "", err
		}
	}
	if dryRun {
		p.Discard()
		return diff, nil // deferred Rollback drops the changes
	}
	if err := tx.Commit(); err != nil {
		p.Discard()
		return "", err
	}

	var activateErr error
	if err := p.Activate(); err != nil {
		var action, target string
		if len(chs) > 0 {
			action, target = chs[0].action, chs[0].id
		}
		s.log.Error("activating nginx config failed after commit", "action", action, "target", target, "changes", len(chs), "error", err)
		p.Discard()
		activateErr = fmt.Errorf("%w: %w", ErrActivateFailed, err)
		var ids []string
		for _, ch := range chs {
			if ch.kind == "host" {
				ids = append(ids, ch.id)
			}
		}
		s.reloadFailed(action, "reload", ids)
	} else {
		s.listening = streamListens(st.Hosts)
		s.ev.Resolve(events.NginxReloadFailed, "nginx")
	}
	s.applied(st)
	for _, ch := range chs {
		s.record(context.WithoutCancel(ctx), a, ch)
	}
	return diff, activateErr
}

// record writes the audit entry. The change is already committed, so a failure is only logged.
func (s *Service) record(ctx context.Context, a Actor, ch change) {
	details := map[string]any{}
	if ch.before != nil {
		details["before"] = ch.before
	}
	if ch.after != nil {
		details["after"] = ch.after
	}
	if err := s.audit.Record(ctx, a.Principal, a.IP, ch.action, ch.kind, ch.id, details); err != nil {
		s.log.Error("writing audit entry failed", "action", ch.action, "target", ch.id, "error", err)
	}
}

// loadState loads the stored state with the global DoS defaults. Callers hold s.mu.
func (s *Service) loadState(ctx context.Context, q hosts.DBTX) (hosts.State, error) {
	st, err := s.repo.LoadState(ctx, q)
	st.Limits = s.limits
	st.Responses, st.OwnResponses, _ = s.responsesLocked()
	return st, err
}

// InitLimits sets the global DoS defaults without rendering: at start-up, before the first Apply.
func (s *Service) InitLimits(l nginx.Limits) {
	s.mu.Lock()
	s.limits = l
	s.mu.Unlock()
}

// Limits returns the global DoS defaults in use.
func (s *Service) Limits() nginx.Limits {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.limits
}

// SetLimits sets the global DoS defaults (the scanner rule request_rate) and, when they changed, renders the stored
// state with them, tests it with nginx -t and activates it (nothing is audited: the settings change is). When the
// render or the test fails, the old defaults and the old config stay and the error is returned (nginx.reload_failed is
// raised like for Apply).
func (s *Service) SetLimits(ctx context.Context, l nginx.Limits) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limits == l {
		return nil
	}
	old := s.limits
	s.limits = l
	st, err := s.loadState(ctx, s.s.DB)
	if err != nil {
		s.limits = old
		return err
	}
	p, err := s.ap.Prepare(ctx, st)
	if err != nil {
		s.limits = old
		if ctx.Err() == nil {
			stage := "config_test"
			if _, ok := errors.AsType[*nginx.RenderError](err); ok {
				stage = "render"
			}
			s.reloadFailed("limits", stage, nil)
		}
		return err
	}
	if err := p.Activate(); err != nil {
		p.Discard()
		if ctx.Err() == nil {
			s.reloadFailed("limits", "reload", nil)
		}
		return fmt.Errorf("%w: %w", ErrActivateFailed, err)
	}
	s.ev.Resolve(events.NginxReloadFailed, "nginx")
	return nil
}

// Apply renders the stored state and activates it (startup, after a Cloudflare refresh).
func (s *Service) Apply(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	st, err := s.loadState(ctx, s.s.DB)
	if err != nil {
		return err
	}
	p, err := s.ap.Prepare(ctx, st)
	if err != nil {
		// Apply runs in the background (startup, certificate reloads): nginx keeps its old config and nobody sees the error.
		if ctx.Err() == nil {
			stage := "config_test"
			if _, ok := errors.AsType[*nginx.RenderError](err); ok {
				stage = "render"
			}
			s.reloadFailed("apply", stage, nil)
		}
		return err
	}
	if err := p.Activate(); err != nil {
		p.Discard()
		s.applied(st)
		if ctx.Err() == nil {
			s.reloadFailed("apply", "reload", nil)
		}
		return fmt.Errorf("%w: %w", ErrActivateFailed, err)
	}
	s.listening = streamListens(st.Hosts)
	s.ev.Resolve(events.NginxReloadFailed, "nginx")
	s.applied(st)
	return nil
}

// TestCertificate renders the stored state with certificate id treated as having a PEM (its files are written,
// its row not yet) and tests it with nginx -t; nothing is activated (certs.CertTester).
func (s *Service) TestCertificate(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadState(ctx, s.s.DB)
	if err != nil {
		return err
	}
	if st.ReadyCerts == nil {
		st.ReadyCerts = map[string]bool{}
	}
	st.ReadyCerts[id] = true
	p, err := s.ap.Prepare(ctx, st)
	if err != nil {
		return err
	}
	p.Discard()
	return nil
}

// streamListens returns the listens of the enabled stream hosts as "tcp/<port>" and "udp/<port>".
func streamListens(hs []hosts.Host) map[string]bool {
	out := map[string]bool{}
	for _, h := range hs {
		if !h.Enabled || h.Kind != hosts.KindStream || h.Stream == nil {
			continue
		}
		for _, proto := range []string{"tcp", "udp"} {
			if h.Stream.Protocol == proto || h.Stream.Protocol == "both" {
				out[proto+"/"+strconv.Itoa(h.Stream.Port)] = true
			}
		}
	}
	return out
}

// probeStreamPorts opens and closes every stream port of hs that nginx does not listen on yet (not in the last
// activated config and not in the stored hosts before the change). nginx would fail to bind such a port on reload.
func (s *Service) probeStreamPorts(hs, before []hosts.Host) error {
	old := streamListens(before)
	want := streamListens(hs)
	keys := make([]string, 0, len(want))
	for k := range want {
		if !old[k] && !s.listening[k] {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		proto, portText, _ := strings.Cut(k, "/")
		port, _ := strconv.Atoi(portText)
		addr := ":" + portText
		var err error
		if proto == "tcp" {
			var ln net.Listener
			if ln, err = net.Listen("tcp", addr); err == nil {
				_ = ln.Close()
			}
		} else {
			var pc net.PacketConn
			if pc, err = net.ListenPacket("udp", addr); err == nil {
				_ = pc.Close()
			}
		}
		if err != nil {
			return &PortUnavailableError{Port: port, Proto: proto, Err: err}
		}
	}
	return nil
}

// ---- hosts ----

func (s *Service) checkReserved(ctx context.Context, h *hosts.Host) error {
	if h.Kind != hosts.KindStream || h.Stream == nil {
		return nil
	}
	if s.httpsPort != 0 && h.Stream.Port == s.httpsPort && h.Stream.Protocol != "tcp" {
		// wraps a ValidationError on stream.port, so the YAML import blocks it like any reserved port
		return &PortUnavailableError{Port: s.httpsPort, Proto: "udp",
			Err: &hosts.ValidationError{Field: "stream.port", Reason: "the UDP side of the HTTPS port serves HTTP/3"}}
	}
	if slices.Contains(s.reserved, h.Stream.Port) {
		return &hosts.ValidationError{Field: "stream.port", Reason: "port is reserved by npme"}
	}
	// The admin server sees such a connection as coming from loopback or this machine, which it always allows;
	// through the HTTP or HTTPS port the admin host would see the stream as the client, which bypasses its
	// network policy.
	fp := h.Stream.ForwardPort
	if (slices.Contains(s.reserved, fp) || (s.adminPort != 0 && fp == s.adminPort)) && isLocalTarget(ctx, h.Stream.Host) {
		return &hosts.ValidationError{Field: "stream.forward_port", Reason: "points at an npme port (HTTP, HTTPS or admin) on this machine"}
	}
	return nil
}

// isLocalTarget reports whether host is this machine: loopback, unspecified, localhost, an address of one of
// its interfaces, or a name that resolves to one of those. A name that does not resolve counts as not local.
func isLocalTarget(ctx context.Context, host string) bool {
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return true
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if addrs, err = net.DefaultResolver.LookupNetIP(lctx, "ip", host); err != nil {
			return false
		}
	}
	ifaddrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		a = a.WithZone("").Unmap()
		if a.IsLoopback() || a.IsUnspecified() {
			return true
		}
		for _, ia := range ifaddrs {
			if n, ok := ia.(*net.IPNet); ok {
				if la, ok := netip.AddrFromSlice(n.IP); ok && la.Unmap() == a {
					return true
				}
			}
		}
	}
	return false
}

// checkCertificate rejects an unknown certificate_id. It reads through tx: with SQLite s.DB would wait for the tx.
func (s *Service) checkCertificate(ctx context.Context, tx *sql.Tx, h *hosts.Host) error {
	if h.CertificateID == "" {
		return nil
	}
	ok, err := s.repo.CertificateExists(ctx, tx, h.CertificateID)
	if err != nil {
		return err
	}
	if !ok {
		return &hosts.ValidationError{Field: "certificate_id", Reason: "unknown certificate " + h.CertificateID}
	}
	return nil
}

// checkSite rejects a site host whose site does not exist. It reads through tx, under the service mutex, so a host
// can never reference a site that GuardSites deletes.
func (s *Service) checkSite(ctx context.Context, tx *sql.Tx, h *hosts.Host) error {
	check := func(field, id string) error {
		ok, err := s.repo.SiteExists(ctx, tx, id)
		if err != nil {
			return err
		}
		if !ok {
			return &hosts.ValidationError{Field: field, Reason: "site not found"}
		}
		return nil
	}
	if h.Kind == hosts.KindSite && h.Site != nil {
		if err := check("site.site_id", h.Site.SiteID); err != nil {
			return err
		}
	}
	// the static sites the host answers blocked addresses, limited requests or (a honeypot) every request with
	if r := h.BlockResponse; r != nil && r.Kind == hosts.ResponseSite {
		if err := check("block_response.site_id", r.SiteID); err != nil {
			return err
		}
	}
	if r := h.LimitResponse; r != nil && r.Kind == hosts.ResponseSite {
		if err := check("limit_response.site_id", r.SiteID); err != nil {
			return err
		}
	}
	if hp := h.Honeypot; hp != nil && hp.Response == hosts.HoneypotSite {
		return check("honeypot.site_id", hp.SiteID)
	}
	return nil
}

// GuardSites runs fn under the service mutex in a transaction, with the stored state loaded in that transaction,
// and commits when fn returns nil. Deleting a site runs in fn: host create and update check the site under the same
// mutex, so no host can start to reference a site while it is deleted. fn may only use tx; nothing is rendered.
func (s *Service) GuardSites(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx, st hosts.State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	st, err := s.loadState(ctx, tx)
	if err != nil {
		return err
	}
	if err := fn(ctx, tx, st); err != nil {
		return err
	}
	return tx.Commit()
}

// checkApp rejects an app host whose app does not exist. Like checkSite it reads through tx under the service mutex,
// so a host can never reference an app that is deleted inside ChangeApps.
func (s *Service) checkApp(ctx context.Context, tx *sql.Tx, h *hosts.Host) error {
	if h.Kind != hosts.KindApp || h.App == nil {
		return nil
	}
	ok, err := s.repo.AppExists(ctx, tx, h.App.AppID)
	if err != nil {
		return err
	}
	if !ok {
		return &hosts.ValidationError{Field: "app.app_id", Reason: "app not found"}
	}
	return nil
}

// ChangeApps runs fn under the service mutex in a transaction, with the stored state loaded in that transaction.
// fn changes apps rows (port, active version) or deletes an app after checking st for hosts that reference it. When
// an enabled app host exists afterwards, the new state is rendered and tested, committed and activated like a host
// change (the onApplied hook runs, a failed activation raises nginx.reload_failed and returns ErrActivateFailed);
// otherwise the transaction is only committed. An error of fn, of the render or of nginx -t rolls everything back.
// action names the change in logs and events. Lock order apps → proxy: the apps service calls this with its own mutex
// held; nothing under s.mu calls into apps. fn may only use tx. Nothing is audited here (the apps service audits).
func (s *Service) ChangeApps(ctx context.Context, action string, fn func(ctx context.Context, tx *sql.Tx, st hosts.State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	st, err := s.loadState(ctx, tx)
	if err != nil {
		return err
	}
	if err := fn(ctx, tx, st); err != nil {
		return err
	}
	if st, err = s.loadState(ctx, tx); err != nil {
		return err
	}
	var appHosts []string
	for _, h := range st.Hosts {
		if h.Enabled && h.Kind == hosts.KindApp {
			appHosts = append(appHosts, h.ID)
		}
	}
	if len(appHosts) == 0 {
		return tx.Commit()
	}
	p, err := s.ap.Prepare(ctx, st)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		p.Discard()
		return err
	}
	var activateErr error
	if err := p.Activate(); err != nil {
		s.log.Error("activating nginx config failed after commit", "action", action, "error", err)
		p.Discard()
		activateErr = fmt.Errorf("%w: %w", ErrActivateFailed, err)
		s.reloadFailed(action, "reload", appHosts)
	} else {
		s.listening = streamListens(st.Hosts)
		s.ev.Resolve(events.NginxReloadFailed, "nginx")
	}
	s.applied(st)
	return activateErr
}

// PlanApps is the dry run of ChangeApps: fn runs in a transaction that is always rolled back; when an enabled app
// host exists afterwards the new state is rendered and tested with nginx -t (*nginx.TestError) and the config diff
// is returned with every snippet hidden (the caller may lack hosts:snippets). Nothing is activated.
func (s *Service) PlanApps(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx, st hosts.State) error) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	before, err := s.loadState(ctx, tx)
	if err != nil {
		return "", err
	}
	if err := fn(ctx, tx, before); err != nil {
		return "", err
	}
	st, err := s.loadState(ctx, tx)
	if err != nil {
		return "", err
	}
	if !slices.ContainsFunc(st.Hosts, func(h hosts.Host) bool { return h.Enabled && h.Kind == hosts.KindApp }) {
		return "", nil
	}
	p, err := s.ap.Prepare(ctx, st)
	if err != nil {
		return "", err
	}
	p.Discard()
	return s.ap.RedactedDiff(before, st)
}

func (s *Service) CreateHost(ctx context.Context, a Actor, h hosts.Host, dryRun bool) (Result[hosts.Host], error) {
	h.ID = ""
	if err := h.Normalize(); err != nil {
		return Result[hosts.Host]{}, err
	}
	if err := s.checkReserved(ctx, &h); err != nil {
		return Result[hosts.Host]{}, err
	}
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		if err := s.checkCertificate(ctx, tx, &h); err != nil {
			return change{}, err
		}
		if err := s.checkSite(ctx, tx, &h); err != nil {
			return change{}, err
		}
		if err := s.checkApp(ctx, tx, &h); err != nil {
			return change{}, err
		}
		if err := s.repo.CreateHost(ctx, tx, &h); err != nil {
			return change{}, err
		}
		return change{action: "host.created", kind: "host", id: h.ID, after: h}, nil
	})
	return result(h, diff, dryRun, err)
}

func (s *Service) UpdateHost(ctx context.Context, a Actor, id string, h hosts.Host, dryRun bool) (Result[hosts.Host], error) {
	h.ID = id
	if err := h.Normalize(); err != nil {
		return Result[hosts.Host]{}, err
	}
	if err := s.checkReserved(ctx, &h); err != nil {
		return Result[hosts.Host]{}, err
	}
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		old, err := s.repo.GetHost(ctx, tx, id)
		if err != nil {
			return change{}, err
		}
		if err := s.checkCertificate(ctx, tx, &h); err != nil {
			return change{}, err
		}
		if err := s.checkSite(ctx, tx, &h); err != nil {
			return change{}, err
		}
		if err := s.checkApp(ctx, tx, &h); err != nil {
			return change{}, err
		}
		if err := s.repo.UpdateHost(ctx, tx, &h); err != nil {
			return change{}, err
		}
		return change{action: "host.updated", kind: "host", id: id, before: old, after: h}, nil
	})
	return result(h, diff, dryRun, err)
}

func (s *Service) DeleteHost(ctx context.Context, a Actor, id string, dryRun bool) (Result[hosts.Host], error) {
	var old hosts.Host
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		var err error
		if old, err = s.repo.GetHost(ctx, tx, id); err != nil {
			return change{}, err
		}
		if err := s.repo.DeleteHost(ctx, tx, id); err != nil {
			return change{}, err
		}
		return change{action: "host.deleted", kind: "host", id: id, before: old}, nil
	})
	return result(old, diff, dryRun, err)
}

func (s *Service) SetHostEnabled(ctx context.Context, a Actor, id string, enabled, dryRun bool) (Result[hosts.Host], error) {
	var h hosts.Host
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		old, err := s.repo.GetHost(ctx, tx, id)
		if err != nil {
			return change{}, err
		}
		h = old
		if old.Enabled == enabled {
			return change{}, errNoChange
		}
		h.Enabled = enabled
		if err := s.repo.UpdateHost(ctx, tx, &h); err != nil {
			return change{}, err
		}
		action := "host.disabled"
		if enabled {
			action = "host.enabled"
		}
		return change{action: action, kind: "host", id: id, before: old, after: h}, nil
	})
	return result(h, diff, dryRun, err)
}

// SetHostAppSec turns the CrowdSec AppSec check of a host on or off (audit host.appsec_enabled or
// host.appsec_disabled). Only proxy, site and app hosts can use it (*hosts.ValidationError, also for the admin host); an
// access list with satisfy any is refused when the configuration is rendered.
func (s *Service) SetHostAppSec(ctx context.Context, a Actor, id string, enabled, dryRun bool) (Result[hosts.Host], error) {
	var h hosts.Host
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		old, err := s.repo.GetHost(ctx, tx, id)
		if err != nil {
			return change{}, err
		}
		h = old
		if old.CrowdSecAppSec == enabled {
			return change{}, errNoChange
		}
		h.CrowdSecAppSec = enabled
		if err := h.Validate(); err != nil {
			return change{}, err
		}
		if err := s.repo.UpdateHost(ctx, tx, &h); err != nil {
			return change{}, err
		}
		action := "host.appsec_disabled"
		if enabled {
			action = "host.appsec_enabled"
		}
		return change{action: action, kind: "host", id: id, before: old, after: h}, nil
	})
	return result(h, diff, dryRun, err)
}

func (s *Service) ListHosts(ctx context.Context) ([]hosts.Host, error) {
	return s.repo.ListHosts(ctx, s.s.DB)
}

func (s *Service) GetHost(ctx context.Context, id string) (hosts.Host, error) {
	return s.repo.GetHost(ctx, s.s.DB, id)
}

// ---- access lists ----

// scrub returns a copy without passwords and hashes.
func scrub(a hosts.AccessList) hosts.AccessList {
	if a.Users != nil {
		users := make([]hosts.BasicUser, len(a.Users))
		for i, u := range a.Users {
			users[i] = hosts.BasicUser{Username: u.Username}
		}
		a.Users = users
	}
	return a
}

// hashUsers runs before the transaction. It copies Users (the caller's slice stays untouched), validates the list
// and replaces every non-empty Password by its bcrypt hash. A client-supplied PasswordHash is always ignored.
// Users with an empty Password end up with an empty PasswordHash; fillUsers resolves them from the stored list.
func hashUsers(a *hosts.AccessList) error {
	a.Users = slices.Clone(a.Users)
	check := *a
	check.Users = slices.Clone(a.Users)
	for i := range a.Users {
		a.Users[i].PasswordHash = ""
		check.Users[i].PasswordHash = ""
		if check.Users[i].Password == "" {
			check.Users[i].PasswordHash = "-" // placeholder, only so Validate accepts the user
		}
	}
	if err := check.Validate(); err != nil {
		return err
	}
	a.Name = check.Name
	for i := range a.Users {
		u := &a.Users[i]
		if u.Password != "" {
			h, err := bcrypt.GenerateFromPassword([]byte(u.Password), bcryptCost)
			if err != nil {
				return err
			}
			u.PasswordHash = string(h)
			u.Password = ""
		}
	}
	return nil
}

// fillUsers gives users without a hash the stored hash of the user with the same username.
func fillUsers(a *hosts.AccessList, old *hosts.AccessList) error {
	oldHash := map[string]string{}
	if old != nil {
		for _, u := range old.Users {
			oldHash[u.Username] = u.PasswordHash
		}
	}
	for i := range a.Users {
		u := &a.Users[i]
		if u.PasswordHash != "" {
			continue
		}
		h, ok := oldHash[u.Username]
		if !ok {
			return &hosts.ValidationError{Field: fmt.Sprintf("access_list.users[%d].password", i), Reason: "required"}
		}
		u.PasswordHash = h
	}
	return a.Validate()
}

func (s *Service) CreateAccessList(ctx context.Context, a Actor, al hosts.AccessList, dryRun bool) (Result[hosts.AccessList], error) {
	al.ID = ""
	if err := hashUsers(&al); err != nil {
		return Result[hosts.AccessList]{}, err
	}
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		if err := s.repo.CreateAccessList(ctx, tx, &al); err != nil {
			return change{}, err
		}
		if err := fleetapply.Commit(ctx, tx, al.ID); err != nil {
			return change{}, err
		}
		return change{action: "access_list.created", kind: "access_list", id: al.ID, after: scrub(al)}, nil
	})
	s.shareChanged(dryRun, err)
	return result(scrub(al), diff, dryRun, err)
}

func (s *Service) UpdateAccessList(ctx context.Context, a Actor, id string, al hosts.AccessList, dryRun bool) (Result[hosts.AccessList], error) {
	if err := s.guardFleet(ctx, fleetapply.KindAccessList, id); err != nil {
		return Result[hosts.AccessList]{}, err
	}
	al.ID = id
	if err := hashUsers(&al); err != nil {
		return Result[hosts.AccessList]{}, err
	}
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		old, err := s.repo.GetAccessList(ctx, tx, id)
		if err != nil {
			return change{}, err
		}
		if err := fillUsers(&al, &old); err != nil {
			return change{}, err
		}
		if err := s.repo.UpdateAccessList(ctx, tx, &al); err != nil {
			return change{}, err
		}
		if err := fleetapply.Commit(ctx, tx, id); err != nil {
			return change{}, err
		}
		return change{action: "access_list.updated", kind: "access_list", id: id, before: scrub(old), after: scrub(al)}, nil
	})
	s.shareChanged(dryRun, err)
	return result(scrub(al), diff, dryRun, err)
}

func (s *Service) DeleteAccessList(ctx context.Context, a Actor, id string, dryRun bool) (Result[hosts.AccessList], error) {
	if err := s.guardDelete(ctx, fleetapply.KindAccessList, id); err != nil {
		return Result[hosts.AccessList]{}, err
	}
	var old hosts.AccessList
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		var err error
		if old, err = s.repo.GetAccessList(ctx, tx, id); err != nil {
			return change{}, err
		}
		if err := s.repo.DeleteAccessList(ctx, tx, id); err != nil {
			return change{}, err
		}
		if err := fleetapply.Commit(ctx, tx, id); err != nil {
			return change{}, err
		}
		return change{action: "access_list.deleted", kind: "access_list", id: id, before: scrub(old)}, nil
	})
	s.shareChanged(dryRun, err)
	return result(scrub(old), diff, dryRun, err)
}

func (s *Service) ListAccessLists(ctx context.Context) ([]hosts.AccessList, error) {
	l, err := s.repo.ListAccessLists(ctx, s.s.DB)
	for i := range l {
		l[i] = scrub(l[i])
	}
	return l, err
}

func (s *Service) GetAccessList(ctx context.Context, id string) (hosts.AccessList, error) {
	al, err := s.repo.GetAccessList(ctx, s.s.DB, id)
	return scrub(al), err
}

// AccessListHashes returns the stored bcrypt hash of every user of the access list, by username. Only for the
// config export with config:export-secrets and for the config import plan; never log or return the hashes elsewhere.
func (s *Service) AccessListHashes(ctx context.Context, id string) (map[string]string, error) {
	al, err := s.repo.GetAccessList(ctx, s.s.DB, id)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(al.Users))
	for _, u := range al.Users {
		out[u.Username] = u.PasswordHash
	}
	return out, nil
}

// ---- networks ----

func (s *Service) CreateNetwork(ctx context.Context, a Actor, n hosts.Network, dryRun bool) (Result[hosts.Network], error) {
	n.ID = ""
	if err := n.Validate(); err != nil {
		return Result[hosts.Network]{}, err
	}
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		if err := s.repo.CreateNetwork(ctx, tx, &n); err != nil {
			return change{}, err
		}
		return change{action: "network.created", kind: "network", id: n.ID, after: n}, nil
	})
	return result(n, diff, dryRun, err)
}

func (s *Service) UpdateNetwork(ctx context.Context, a Actor, id string, n hosts.Network, dryRun bool) (Result[hosts.Network], error) {
	n.ID = id
	if err := n.Validate(); err != nil {
		return Result[hosts.Network]{}, err
	}
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		old, err := s.repo.GetNetwork(ctx, tx, id)
		if err != nil {
			return change{}, err
		}
		if err := s.repo.UpdateNetwork(ctx, tx, &n); err != nil {
			return change{}, err
		}
		return change{action: "network.updated", kind: "network", id: id, before: old, after: n}, nil
	})
	return result(n, diff, dryRun, err)
}

func (s *Service) DeleteNetwork(ctx context.Context, a Actor, id string, dryRun bool) (Result[hosts.Network], error) {
	var old hosts.Network
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		var err error
		if old, err = s.repo.GetNetwork(ctx, tx, id); err != nil {
			return change{}, err
		}
		if err := s.repo.DeleteNetwork(ctx, tx, id); err != nil {
			return change{}, err
		}
		return change{action: "network.deleted", kind: "network", id: id, before: old}, nil
	})
	return result(old, diff, dryRun, err)
}

func (s *Service) ListNetworks(ctx context.Context) ([]hosts.Network, error) {
	return s.repo.ListNetworks(ctx, s.s.DB)
}

func (s *Service) GetNetwork(ctx context.Context, id string) (hosts.Network, error) {
	return s.repo.GetNetwork(ctx, s.s.DB, id)
}

// ---- proxy profiles ----

func (s *Service) CreateProxyProfile(ctx context.Context, a Actor, p hosts.ProxyProfile, dryRun bool) (Result[hosts.ProxyProfile], error) {
	p.ID = ""
	if err := p.Validate(); err != nil {
		return Result[hosts.ProxyProfile]{}, err
	}
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		if err := s.repo.CreateProxyProfile(ctx, tx, &p); err != nil {
			return change{}, err
		}
		return change{action: "proxy_profile.created", kind: "proxy_profile", id: p.ID, after: p}, nil
	})
	return result(p, diff, dryRun, err)
}

func (s *Service) UpdateProxyProfile(ctx context.Context, a Actor, id string, p hosts.ProxyProfile, dryRun bool) (Result[hosts.ProxyProfile], error) {
	p.ID = id
	if err := p.Validate(); err != nil {
		return Result[hosts.ProxyProfile]{}, err
	}
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		old, err := s.repo.GetProxyProfile(ctx, tx, id)
		if err != nil {
			return change{}, err
		}
		if err := s.repo.UpdateProxyProfile(ctx, tx, &p); err != nil {
			return change{}, err
		}
		return change{action: "proxy_profile.updated", kind: "proxy_profile", id: id, before: old, after: p}, nil
	})
	return result(p, diff, dryRun, err)
}

func (s *Service) DeleteProxyProfile(ctx context.Context, a Actor, id string, dryRun bool) (Result[hosts.ProxyProfile], error) {
	var old hosts.ProxyProfile
	diff, err := s.run(ctx, a, dryRun, func(tx *sql.Tx) (change, error) {
		var err error
		if old, err = s.repo.GetProxyProfile(ctx, tx, id); err != nil {
			return change{}, err
		}
		if err := s.repo.DeleteProxyProfile(ctx, tx, id); err != nil {
			return change{}, err
		}
		return change{action: "proxy_profile.deleted", kind: "proxy_profile", id: id, before: old}, nil
	})
	return result(old, diff, dryRun, err)
}

func (s *Service) ListProxyProfiles(ctx context.Context) ([]hosts.ProxyProfile, error) {
	return s.repo.ListProxyProfiles(ctx, s.s.DB)
}

func (s *Service) GetProxyProfile(ctx context.Context, id string) (hosts.ProxyProfile, error) {
	return s.repo.GetProxyProfile(ctx, s.s.DB, id)
}

// RefreshCloudflareRanges sets the CIDRs of every cloudflare profile with AutoUpdate to ranges when they differ.
// Each profile is read, compared and written in one locked transaction, so a concurrent edit is never overwritten
// with stale data. It returns the number of updated profiles; failed profiles are skipped and the first error is returned.
func (s *Service) RefreshCloudflareRanges(ctx context.Context, a Actor, ranges []string) (updated int, err error) {
	all, err := s.repo.ListProxyProfiles(ctx, s.s.DB)
	if err != nil {
		return 0, err
	}
	for _, listed := range all {
		if listed.Kind != "cloudflare" || !listed.AutoUpdate {
			continue
		}
		changed := false
		_, perr := s.run(ctx, a, false, func(tx *sql.Tx) (change, error) {
			old, err := s.repo.GetProxyProfile(ctx, tx, listed.ID)
			if err != nil {
				return change{}, err
			}
			if old.Kind != "cloudflare" || !old.AutoUpdate || sameCIDRs(old.CIDRs, ranges) {
				return change{}, errNoChange
			}
			p := old
			p.CIDRs = slices.Clone(ranges)
			if err := p.Validate(); err != nil {
				return change{}, err
			}
			if err := s.repo.UpdateProxyProfile(ctx, tx, &p); err != nil {
				return change{}, err
			}
			changed = true
			return change{action: "proxy_profile.updated", kind: "proxy_profile", id: p.ID, before: old, after: p}, nil
		})
		if changed && (perr == nil || errors.Is(perr, ErrActivateFailed)) {
			updated++
		}
		if perr != nil && err == nil {
			err = perr
		}
	}
	return updated, err
}

// sameCIDRs compares two CIDR sets, ignoring order, duplicates and spelling.
func sameCIDRs(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, s := range in {
			if p, err := netip.ParsePrefix(s); err == nil {
				s = p.Masked().String()
			}
			out = append(out, s)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

// ---- batch import ----

// Batch is a set of new and changed networks, proxy profiles, access lists and hosts that is validated, written,
// rendered and tested together. Every new object has its ID set by the caller (lower-case UUID); hosts may refer to
// objects of the batch and to certificates that Pre inserts.
type Batch struct {
	// Creates.
	Networks    []hosts.Network
	Profiles    []hosts.ProxyProfile
	AccessLists []hosts.AccessList // users with plain-text Password, hashed like CreateAccessList
	Hosts       []hosts.Host
	// Update replaces existing objects (by ID), like the single updates do.
	Update BatchUpdate
	// KeepHashes: access-list users with a bcrypt PasswordHash and no Password keep that hash.
	KeepHashes bool
	// Pre runs first inside the transaction (certs.Service.Import inserts credentials and certificates). Only tx may be used.
	Pre func(ctx context.Context, tx *sql.Tx) error
}

// BatchUpdate holds the existing objects a Batch replaces, each with its stored ID.
type BatchUpdate struct {
	Networks    []hosts.Network
	Profiles    []hosts.ProxyProfile
	AccessLists []hosts.AccessList
	Hosts       []hosts.Host
}

// BatchResult is the outcome of ImportBatch.
type BatchResult struct {
	Networks    []hosts.Network
	Profiles    []hosts.ProxyProfile
	AccessLists []hosts.AccessList // without passwords and hashes
	Hosts       []hosts.Host
	Diff        string
	DryRun      bool
}

// ItemError names the failing object of a batch: Kind "network", "proxy_profile", "access_list" or "host", Index its
// position in the creates of the Batch, or in Batch.Update when Update is set.
type ItemError struct {
	Kind   string
	Index  int
	Update bool
	Err    error
}

func (e *ItemError) Error() string {
	if e.Update {
		return fmt.Sprintf("%s update %d: %v", e.Kind, e.Index, e.Err)
	}
	return fmt.Sprintf("%s %d: %v", e.Kind, e.Index, e.Err)
}

func (e *ItemError) Unwrap() error { return e.Err }

// CheckHost normalizes and validates h like CreateHost does before its transaction (Normalize + reserved ports).
// Like CreateHost, Normalize writes through the pointer fields of h (Proxy, Redirect, Stream, Proxy.Locations), so the
// caller's structs are normalized too.
func (s *Service) CheckHost(ctx context.Context, h hosts.Host) (hosts.Host, error) {
	if err := h.Normalize(); err != nil {
		return hosts.Host{}, err
	}
	if err := s.checkReserved(ctx, &h); err != nil {
		return hosts.Host{}, err
	}
	return h, nil
}

// CheckAccessList validates al like CreateAccessList (users need a Password) and returns the normalized copy without hashing.
func CheckAccessList(al hosts.AccessList) (hosts.AccessList, error) {
	al.Users = slices.Clone(al.Users)
	for i := range al.Users {
		al.Users[i].PasswordHash = "" // as in hashUsers: a supplied hash is ignored, so a Password is required
	}
	if err := al.Validate(); err != nil {
		return hosts.AccessList{}, err
	}
	return al, nil
}

// batchList hashes the users of al like hashUsers. With keep, a user with a bcrypt PasswordHash and no Password keeps
// that hash. Users left without a hash are filled from the stored list (updates) or rejected (creates) in the tx.
func batchList(al hosts.AccessList, keep bool) (hosts.AccessList, error) {
	kept := make([]string, len(al.Users))
	if keep {
		for i, u := range al.Users {
			if u.Password != "" || u.PasswordHash == "" {
				continue
			}
			if err := CheckHash(u.PasswordHash); err != nil {
				return hosts.AccessList{}, &hosts.ValidationError{Field: fmt.Sprintf("access_list.users[%d].password_hash", i), Reason: err.Error()}
			}
			kept[i] = u.PasswordHash
		}
	}
	if err := hashUsers(&al); err != nil {
		return hosts.AccessList{}, err
	}
	for i, h := range kept {
		if h != "" {
			al.Users[i].PasswordHash = h
		}
	}
	return al, nil
}

// batchItems runs check on every item of a batch list (before the transaction). Every item needs its ID.
func batchItems[T any](items []T, kind string, update bool, id func(T) string, check func(T) (T, error)) ([]T, error) {
	out := make([]T, len(items))
	for i, x := range items {
		if id(x) == "" {
			return nil, &ItemError{Kind: kind, Index: i, Update: update, Err: &hosts.ValidationError{Field: "id", Reason: "required"}}
		}
		y, err := check(x)
		if err != nil {
			return nil, &ItemError{Kind: kind, Index: i, Update: update, Err: err}
		}
		out[i] = y
	}
	return out, nil
}

// ImportBatch creates and updates everything in one transaction with one render + nginx -t, one commit and one
// activation. Order in the transaction: Pre, networks (creates, then updates), proxy profiles, access lists, hosts.
// Audit: network.created|updated, proxy_profile.created|updated, access_list.created|updated and host.created|updated
// per object, as the single operations write them. Errors of one object are *ItemError; nginx test errors,
// *PortUnavailableError and ErrActivateFailed are returned as from CreateHost. Like CreateHost, Normalize writes
// through the pointer fields of the hosts (Proxy, Redirect, Stream, Proxy.Locations), so the caller's structs are
// normalized too. The result lists the creates first, then the updates; access lists without passwords and hashes.
func (s *Service) ImportBatch(ctx context.Context, a Actor, b Batch, dryRun bool) (BatchResult, error) {
	netID := func(n hosts.Network) string { return n.ID }
	profID := func(p hosts.ProxyProfile) string { return p.ID }
	listID := func(l hosts.AccessList) string { return l.ID }
	hostID := func(h hosts.Host) string { return h.ID }
	checkNet := func(n hosts.Network) (hosts.Network, error) { return n, n.Validate() }
	checkProf := func(p hosts.ProxyProfile) (hosts.ProxyProfile, error) { return p, p.Validate() }
	checkList := func(l hosts.AccessList) (hosts.AccessList, error) { return batchList(l, b.KeepHashes) }
	checkHost := func(h hosts.Host) (hosts.Host, error) {
		if err := h.Normalize(); err != nil {
			return hosts.Host{}, err
		}
		return h, s.checkReserved(ctx, &h)
	}
	// before the transaction (SQLite has one connection): a copy of the fleet controller is never updated by an import
	for i, l := range b.Update.AccessLists {
		if err := s.guardFleet(ctx, fleetapply.KindAccessList, l.ID); err != nil {
			return BatchResult{}, &ItemError{Kind: "access_list", Index: i, Update: true, Err: err}
		}
	}

	nets, err := batchItems(b.Networks, "network", false, netID, checkNet)
	if err != nil {
		return BatchResult{}, err
	}
	netsUp, err := batchItems(b.Update.Networks, "network", true, netID, checkNet)
	if err != nil {
		return BatchResult{}, err
	}
	profs, err := batchItems(b.Profiles, "proxy_profile", false, profID, checkProf)
	if err != nil {
		return BatchResult{}, err
	}
	profsUp, err := batchItems(b.Update.Profiles, "proxy_profile", true, profID, checkProf)
	if err != nil {
		return BatchResult{}, err
	}
	lists, err := batchItems(b.AccessLists, "access_list", false, listID, checkList)
	if err != nil {
		return BatchResult{}, err
	}
	listsUp, err := batchItems(b.Update.AccessLists, "access_list", true, listID, checkList)
	if err != nil {
		return BatchResult{}, err
	}
	hs, err := batchItems(b.Hosts, "host", false, hostID, checkHost)
	if err != nil {
		return BatchResult{}, err
	}
	hsUp, err := batchItems(b.Update.Hosts, "host", true, hostID, checkHost)
	if err != nil {
		return BatchResult{}, err
	}

	diff, err := s.runMany(ctx, a, dryRun, func(tx *sql.Tx) ([]change, error) {
		if b.Pre != nil {
			if err := b.Pre(ctx, tx); err != nil {
				return nil, err
			}
		}
		var chs []change
		item := func(kind string, i int, update bool, err error) error {
			return &ItemError{Kind: kind, Index: i, Update: update, Err: err}
		}

		for i := range nets {
			n := &nets[i]
			if err := s.repo.CreateNetwork(ctx, tx, n); err != nil {
				return nil, item("network", i, false, err)
			}
			chs = append(chs, change{action: "network.created", kind: "network", id: n.ID, after: *n})
		}
		for i := range netsUp {
			n := &netsUp[i]
			old, err := s.repo.GetNetwork(ctx, tx, n.ID)
			if err == nil {
				err = s.repo.UpdateNetwork(ctx, tx, n)
			}
			if err != nil {
				return nil, item("network", i, true, err)
			}
			chs = append(chs, change{action: "network.updated", kind: "network", id: n.ID, before: old, after: *n})
		}

		for i := range profs {
			p := &profs[i]
			if err := s.repo.CreateProxyProfile(ctx, tx, p); err != nil {
				return nil, item("proxy_profile", i, false, err)
			}
			chs = append(chs, change{action: "proxy_profile.created", kind: "proxy_profile", id: p.ID, after: *p})
		}
		for i := range profsUp {
			p := &profsUp[i]
			old, err := s.repo.GetProxyProfile(ctx, tx, p.ID)
			if err == nil {
				err = s.repo.UpdateProxyProfile(ctx, tx, p)
			}
			if err != nil {
				return nil, item("proxy_profile", i, true, err)
			}
			chs = append(chs, change{action: "proxy_profile.updated", kind: "proxy_profile", id: p.ID, before: old, after: *p})
		}

		for i := range lists {
			l := &lists[i]
			err := fillUsers(l, nil)
			if err == nil {
				err = s.repo.CreateAccessList(ctx, tx, l)
			}
			if err != nil {
				return nil, item("access_list", i, false, err)
			}
			chs = append(chs, change{action: "access_list.created", kind: "access_list", id: l.ID, after: scrub(*l)})
		}
		for i := range listsUp {
			l := &listsUp[i]
			old, err := s.repo.GetAccessList(ctx, tx, l.ID)
			if err == nil {
				err = fillUsers(l, &old)
			}
			if err == nil {
				err = s.repo.UpdateAccessList(ctx, tx, l)
			}
			if err != nil {
				return nil, item("access_list", i, true, err)
			}
			chs = append(chs, change{action: "access_list.updated", kind: "access_list", id: l.ID, before: scrub(old), after: scrub(*l)})
		}

		checks := func(h *hosts.Host) error {
			if err := s.checkCertificate(ctx, tx, h); err != nil {
				return err
			}
			if err := s.checkSite(ctx, tx, h); err != nil {
				return err
			}
			return s.checkApp(ctx, tx, h)
		}
		for i := range hs {
			h := &hs[i]
			err := checks(h)
			if err == nil {
				err = s.repo.CreateHost(ctx, tx, h)
			}
			if err != nil {
				return nil, item("host", i, false, err)
			}
			chs = append(chs, change{action: "host.created", kind: "host", id: h.ID, after: *h})
		}
		for i := range hsUp {
			h := &hsUp[i]
			old, err := s.repo.GetHost(ctx, tx, h.ID)
			if err == nil && (old.Kind == hosts.KindAdmin || old.Kind != h.Kind) {
				// the admin host has its own rules (settings:write, loopback guard); a kind change is a delete + create
				err = &hosts.ValidationError{Field: "kind", Reason: "an import cannot change the admin host or the kind of a host"}
			}
			if err == nil {
				err = checks(h)
			}
			if err == nil {
				err = s.repo.UpdateHost(ctx, tx, h)
			}
			if err != nil {
				return nil, item("host", i, true, err)
			}
			chs = append(chs, change{action: "host.updated", kind: "host", id: h.ID, before: old, after: *h})
		}
		return chs, nil
	})
	if err != nil && !errors.Is(err, ErrActivateFailed) {
		return BatchResult{}, err
	}
	if len(lists)+len(listsUp) > 0 {
		s.shareChanged(dryRun, err)
	}
	lists = append(lists, listsUp...)
	for i := range lists {
		lists[i] = scrub(lists[i])
	}
	return BatchResult{
		Networks: append(nets, netsUp...), Profiles: append(profs, profsUp...), AccessLists: lists,
		Hosts: append(hs, hsUp...), Diff: diff, DryRun: dryRun,
	}, err
}

// result builds the Result. On ErrActivateFailed the change is committed, so the item is returned with the error.
func result[T any](item T, diff string, dryRun bool, err error) (Result[T], error) {
	if err != nil && !errors.Is(err, ErrActivateFailed) {
		var zero T
		return Result[T]{Item: zero}, err
	}
	return Result[T]{Item: item, Diff: diff, DryRun: dryRun}, err
}
