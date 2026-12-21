package server

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/builds"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/crowdsec"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/errorlog"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/notify"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

// errNoAdminUser: a pairing needs the admin user, who owns the fleet token.
var errNoAdminUser = errors.New("fleet: the instance has no admin user yet")

type fleetDeps struct {
	store     *store.Store
	identity  ssh.Signer
	tokens    *authz.Tokens
	audit     *audit.Logger
	notify    *notify.Service
	proxy     *proxy.Service
	certs     *certs.Service
	scanner   *scanner.Service
	crowdsec  *crowdsec.Service
	hostwatch *hostwatch.Watcher
	uptime    *uptime.Service
	adminHost func(ctx context.Context) (string, bool, error)
	health    func(ctx context.Context) fleet.Health
	now       func() time.Time
	log       *slog.Logger
	// metrics counts the live cache lookups (nil in tests)
	metrics fleet.CacheMetrics
}

// newFleet builds the fleet service (controller, member, socket, shared copies) and connects it to the notification,
// certificate and proxy services: their changes start a reconcile of the shared objects, and their copies are
// read-only. Call it before the notification service runs: the hooks are plain field writes.
func newFleet(ctx context.Context, d fleetDeps) *fleet.Service {
	repo := fleetstore.NewRepo(d.store, d.now)
	var svc *fleet.Service // set below, before anything calls name
	name := func(ctx context.Context) string { return svc.Name(ctx) }

	// The offline delay of the stored settings; UpdateSettings changes it on both sides later.
	delay := fleet.DefaultOfflineDelay
	if st, err := fleet.NewService(fleet.ServiceOptions{Repo: repo}).Settings(ctx); err != nil {
		d.log.Error("fleet: read the settings; using the default offline delay", "error", err)
	} else {
		delay = time.Duration(st.OfflineDelayMinutes) * time.Minute
	}

	// The automatic fleet addresses (never banned): the controller's own list of its instances' addresses, the list in
	// the allow-list copy, on a managed instance the controller address it saw at the last connect and, on the controller,
	// its own public address as the instances see it.
	auto := fleet.NewAutoSet(repo, d.scanner.SetFleetAuto)
	auto.Init(ctx)
	var ctrl *fleet.Controller // set below, before the controller runs (only it calls Do)
	cache := fleet.NewCache(fleet.CacheOptions{
		Repo: repo, Now: d.now, Log: d.log,
		Do: func(ctx context.Context, id string, req *http.Request) (*http.Response, error) {
			return ctrl.Do(ctx, id, req)
		},
	})
	// Uptime checks from several locations: the controller sends the definitions as shares and takes the results
	// (ProbeSink); a managed instance runs them with the uptime remote runner.
	// Status pages that list monitors of other instances keep those entries in the fleet table; the controller feeds
	// them with the public snapshots of the instances that run the monitors.
	var (
		probeSink    fleet.ProbeSink
		probeRunner  fleet.ProbeRunner
		probeTarget  fleet.ProbeTarget
		entries      *fleet.StatusEntries
		statusUptime fleet.StatusUptime
	)
	if d.uptime != nil {
		probeSink, probeRunner, probeTarget = d.uptime, d.uptime.RemoteRunner(), d.uptime.RemoteRunner()
		entries, statusUptime = fleet.NewStatusEntries(repo, d.now), d.uptime
	}
	ctrl = fleet.NewController(fleet.ControllerOptions{
		Repo: repo, Identity: d.identity, Events: d.notify, Audit: d.audit, Now: d.now, Log: d.log,
		Version: version.Version, Name: name, OfflineDelay: delay, Cache: cache, Probes: probeSink,
		StatusEntries: entries, StatusUptime: statusUptime, HostWatch: d.hostwatch, OnAutoAddrs: auto.SetOwn,
		// the controller's own public address as its instances see it (majority) is never blocked and own traffic here too
		OnSelfAddr: auto.SetSelf,
		// the union host sweep: the instances' reports and the controller's own go into its scanner
		Sweep: d.scanner, SweepSelf: d.scanner,
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{
			Notify: d.notify, Certs: d.certs, Proxy: d.proxy, Uptime: d.uptime, Repo: repo,
			HostKeys: fleet.HostKeysFunc(d.proxy), Identity: d.identity, Log: d.log,
			// the controller's own blocking rules (its stored settings without the allow fields)
			// and its block responses as the fleet default (sites by name)
			Rules: func() scanner.Rules {
				set, _ := d.scanner.Settings()
				r := set.Rules()
				if resp, err := d.proxy.SharedResponses(context.Background()); err != nil {
					d.log.Error("fleet: the block responses cannot be shared", "error", err)
				} else {
					r.Responses = resp
				}
				return r
			},
		}),
	})
	// The fleet allow list (controller) or its copy (managed instance) joins the scanner's never-block set. The server
	// applied the start list before scanner.Load (fleet.AllowAtStart); these hooks follow the changes. When the fleet
	// ends, the entries move into the local allow_cidrs (scanner.MergeAllow, up to 100).
	mergeAllow := func(ctx context.Context, cidrs []string) ([]string, error) {
		return d.scanner.MergeAllow(ctx, authz.Principal{Kind: authz.PrincipalSystem, Label: "fleet"}, "fleet", cidrs)
	}
	mergeAllowHosts := func(ctx context.Context, names []string) ([]string, error) {
		return d.scanner.MergeAllowHosts(ctx, authz.Principal{Kind: authz.PrincipalSystem, Label: "fleet"}, "fleet", names)
	}
	applier := fleet.NewShareApplier(fleet.ShareApplierOptions{
		Repo: repo, Notify: d.notify, Certs: d.certs, Proxy: d.proxy, HostIDs: fleet.HostIDsFunc(d.proxy),
		Allow: func(cidrs, names, addrs []string) {
			d.scanner.SetSharedAllow(cidrs)
			d.scanner.SetSharedHosts(names)
			auto.SetShared(addrs)
		},
		// The blocking rules copy replaces the rule fields of the local settings (the start applied the stored copy
		// with fleet.RulesAtStart); the fleet reset drops it and the rule overrides.
		Rules: func(r *scanner.Rules, controller string) {
			var resp *hosts.Responses // the fleet default of the block responses goes to the proxy service
			if r != nil {
				resp = r.Responses
			}
			d.proxy.SetFleetResponses(resp, controller)
			d.scanner.SetFleetRulesFrom(r, controller)
		},
		CheckRules:         d.scanner.CheckFleetRules, // a copy with too many distinct request rates is refused
		ClearRuleOverrides: d.scanner.ClearRuleOverrides,
		// fleet block copies (F6): scanner blocks with the fleet block's ID, released when the fleet block ends
		Blocks: d.scanner,
		Probes: probeTarget, Log: d.log,
	})
	notices := fleet.NewNotices(0)
	member := fleet.NewMember(fleet.MemberOptions{
		Repo: repo, Identity: d.identity, Tokens: d.tokens, WithPrincipal: api.WithInProcessPrincipal,
		Events: d.notify, Audit: d.audit, Now: d.now, Log: d.log, Version: version.Version, Name: name,
		AdminUserID: func(ctx context.Context) (string, error) { return adminUserID(ctx, d.store) },
		Health:      d.health, Shares: applier, OfflineDelay: delay, Notices: notices, MergeAllow: mergeAllow, MergeAllowHosts: mergeAllowHosts,
		Probes: probeRunner, StatusEntries: entries, StatusUptime: statusUptime, Sweep: d.scanner,
		// the other instances' addresses seen on their peer connections are never banned (Ruling R2), whatever the
		// controller's rights or the allow list's share choice
		OnPeerAddrs: auto.SetPeers,
		// the controller copies the captcha secret of this instance to other instances (copy-captcha-secret)
		CaptchaSecret: captchaSource(d.crowdsec),
	})
	// The fleet socket may get a connection before Run has loaded the membership.
	if err := member.Load(ctx); err != nil {
		d.log.Error("fleet: load the membership", "error", err)
	}
	sock := fleet.NewSocket(fleet.SocketOptions{
		Repo: repo, Identity: d.identity, Limiter: auth.NewLoginLimiter(d.now), Now: d.now, Log: d.log,
		Pair: member.Pair, Member: member, OnControllerAddr: func(string) { auto.Refresh() }, OnPeerAddr: member.PeerAddrSeen,
	})
	svc = fleet.NewService(fleet.ServiceOptions{
		Repo: repo, Identity: d.identity, Controller: ctrl, Member: member, Socket: sock, Shares: applier, Notices: notices,
		Audit: d.audit, Now: d.now, AdminHost: d.adminHost,
		OnAllowChanged: d.scanner.SetSharedAllow, MergeAllow: mergeAllow,
		OnAllowHostsChanged: d.scanner.SetSharedHosts, MergeAllowHosts: mergeAllowHosts,
		Scanner: d.scanner, CacheMetrics: d.metrics, Log: d.log,
	})
	// Fleet blocks: every automatic block goes to the controller (Ruling R3); while managed, the copies are read-only
	// here (they end on the controller); after the fleet they stay until they expire (Ruling R4).
	d.scanner.SetOnAutoBlock(svc.ReportBlock)
	d.scanner.SetFleetManaged(member.Managed)
	// an address whose union host sweep reaches the threshold becomes a fleet block (on other roles the blocker fails
	// with ErrWrongRole and the scanner blocks it here; only a controller has a union)
	d.scanner.SetFleetBlocker(svc.SweepBlocker())
	// a change of the controller's never-block set withdraws the fleet blocks it now covers
	d.scanner.SetOnRecheck(svc.RecheckFleetBlocks)
	d.notify.SetOnChange(svc.SharesChanged)
	// a change of the controller's scanner settings (the blocking rules) reconciles the instances; on other roles
	// SharesChanged does nothing
	d.scanner.AddOnSettingsSaved(svc.SharesChanged)
	d.notify.SetManagedCheck(svc.IsManaged)
	// second hooks next to the F2 change notices (fleetChangeHooks), which they do not replace
	d.certs.SetOnShareChange(svc.SharesChanged)
	d.proxy.SetOnShareChange(svc.SharesChanged)
	// IsManaged reads only fleet_copies: it may run under the certs mutex (configdoc import) and once per listed row
	d.certs.SetManagedCheck(svc.IsManaged)
	d.proxy.SetManagedCheck(svc.IsManaged)
	// Deleting a shared certificate or access list while a host on an instance uses its copy: 409 in_use. The guard
	// acts only while this instance is a controller and never for the fleet apply; the services call it before
	// taking their mutex or opening a transaction, so its calls to the instances hold no service lock.
	d.certs.SetDeleteGuard(svc.ShareDeleteGuard)
	d.proxy.SetDeleteGuard(svc.ShareDeleteGuard)
	if d.uptime != nil {
		wireUptimeLocations(d.uptime, ctrl, svc)
		d.uptime.SetPageExtras(entries)
		// entries of deleted pages or on a position a local row holds (left by a backup restore)
		if n, err := entries.Cleanup(ctx); err != nil {
			d.log.Error("fleet: remove orphan status page entries", "error", err)
		} else if n > 0 {
			d.log.Info("fleet: removed orphan status page entries", "count", n)
		}
	}

	role, err := repo.Role(ctx)
	if err != nil {
		d.log.Error("fleet: read the role", "error", err)
	}
	d.log.Info("fleet ready", "role", role, "host_key", fleet.Fingerprint(d.identity.PublicKey()))
	return svc
}

// fleetChangeHooks marks the cached lists that background work changes (no REST write sees these changes). The
// hooks only mark; Notices.Mark never blocks. An uptime change also asks the controller for a status feed run
// (statusChanged never blocks; it does nothing unless this instance is a controller).
func fleetChangeHooks(n *fleet.Notices, statusChanged func(), up *uptime.Service, c *certs.Service, b *builds.Service,
	sc *scanner.Service, errs *errorlog.Service) {
	up.SetOnChange(func() {
		n.Mark("list-uptime-monitors")
		statusChanged()
	})
	c.SetOnChange(func() { n.Mark("list-certificates") })
	b.SetOnChange(func() { n.Mark("list-builds") })
	sc.SetOnChange(func() { n.Mark("list-scanner-blocks") })
	errs.SetOnChange(func() { n.Mark("list-error-incidents") })
}

// wireUptimeLocations connects the uptime checks from several locations to the fleet controller: the instances are
// the locations (ready = connected with a compatible version, with the reasons of checks they do not run), a change of
// a monitor that checks from other instances reconciles the shares, and a manual check asks its instances to probe at
// once. The location list is read by the uptime scheduler without its locks; the local name is cached for a minute.
func wireUptimeLocations(up *uptime.Service, ctrl *fleet.Controller, svc *fleet.Service) {
	var (
		nameMu   sync.Mutex
		name     string
		nameRead time.Time
	)
	localName := func() string {
		nameMu.Lock()
		defer nameMu.Unlock()
		if name == "" || time.Since(nameRead) > time.Minute {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			name, nameRead = svc.Name(ctx), time.Now()
			cancel()
		}
		return name
	}
	up.SetOnProbesChanged(svc.SharesChanged)
	up.SetOnCheckNow(func(id string) { ctrl.ProbeNow(id, up.ProbeInstances(id)) })
	up.SetLocations(func() []uptime.LocationInstance {
		list := ctrl.Status()
		out := make([]uptime.LocationInstance, 0, len(list)+1)
		out = append(out, uptime.LocationInstance{ID: uptime.LocalLocation, Name: localName()})
		for _, st := range list {
			out = append(out, uptime.LocationInstance{ID: st.ID, Name: st.Name, Ready: st.State == fleet.StateOnline,
				Skipped: st.ProbeSkips})
		}
		return out
	})
}

// adminUserID returns the ID of the admin user (the first user, like npme reset-admin).
func adminUserID(ctx context.Context, st *store.Store) (string, error) {
	var id string
	err := st.DB.QueryRowContext(ctx, "SELECT id FROM users ORDER BY created_at, id LIMIT 1").Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errNoAdminUser
	}
	return id, err
}

// captchaSource reads the captcha credentials of this instance for the controller; nil without CrowdSec.
func captchaSource(cs *crowdsec.Service) fleet.CaptchaSource {
	if cs == nil {
		return nil
	}
	return func(ctx context.Context) (fleet.CaptchaCredentials, error) {
		p, site, secret, err := cs.CaptchaCredentials(ctx)
		return fleet.CaptchaCredentials{Provider: p, SiteID: site, Secret: secret}, err
	}
}
