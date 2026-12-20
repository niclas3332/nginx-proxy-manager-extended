package server

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/builds"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/errorlog"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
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
	adminHost func(ctx context.Context) (string, bool, error)
	health    func(ctx context.Context) fleet.Health
	now       func() time.Time
	log       *slog.Logger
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

	var ctrl *fleet.Controller // set below, before the controller runs (only it calls Do)
	cache := fleet.NewCache(fleet.CacheOptions{
		Repo: repo, Now: d.now, Log: d.log,
		Do: func(ctx context.Context, id string, req *http.Request) (*http.Response, error) {
			return ctrl.Do(ctx, id, req)
		},
	})
	ctrl = fleet.NewController(fleet.ControllerOptions{
		Repo: repo, Identity: d.identity, Events: d.notify, Audit: d.audit, Now: d.now, Log: d.log,
		Version: version.Version, Name: name, OfflineDelay: delay, Cache: cache,
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{
			Notify: d.notify, Certs: d.certs, Proxy: d.proxy, Repo: repo,
			HostKeys: fleet.HostKeysFunc(d.proxy), Identity: d.identity, Log: d.log,
		}),
	})
	// The fleet allow list (controller) or its copy (managed instance) joins the scanner's never-block set. The server
	// applied the start list before scanner.Load (fleet.AllowAtStart); these hooks follow the changes. When the fleet
	// ends, the entries move into the local allow_cidrs (scanner.MergeAllow, up to 100).
	mergeAllow := func(ctx context.Context, cidrs []string) ([]string, error) {
		return d.scanner.MergeAllow(ctx, authz.Principal{Kind: authz.PrincipalSystem, Label: "fleet"}, "fleet", cidrs)
	}
	applier := fleet.NewShareApplier(fleet.ShareApplierOptions{
		Repo: repo, Notify: d.notify, Certs: d.certs, Proxy: d.proxy, HostIDs: fleet.HostIDsFunc(d.proxy),
		Allow: d.scanner.SetSharedAllow, Log: d.log,
	})
	notices := fleet.NewNotices(0)
	member := fleet.NewMember(fleet.MemberOptions{
		Repo: repo, Identity: d.identity, Tokens: d.tokens, WithPrincipal: api.WithInProcessPrincipal,
		Events: d.notify, Audit: d.audit, Now: d.now, Log: d.log, Version: version.Version, Name: name,
		AdminUserID: func(ctx context.Context) (string, error) { return adminUserID(ctx, d.store) },
		Health:      d.health, Shares: applier, OfflineDelay: delay, Notices: notices, MergeAllow: mergeAllow,
	})
	// The fleet socket may get a connection before Run has loaded the membership.
	if err := member.Load(ctx); err != nil {
		d.log.Error("fleet: load the membership", "error", err)
	}
	sock := fleet.NewSocket(fleet.SocketOptions{
		Repo: repo, Identity: d.identity, Limiter: auth.NewLoginLimiter(d.now), Now: d.now, Log: d.log,
		Pair: member.Pair, Member: member,
	})
	svc = fleet.NewService(fleet.ServiceOptions{
		Repo: repo, Identity: d.identity, Controller: ctrl, Member: member, Socket: sock, Shares: applier, Notices: notices,
		Audit: d.audit, Now: d.now, AdminHost: d.adminHost,
		OnAllowChanged: d.scanner.SetSharedAllow, MergeAllow: mergeAllow, Log: d.log,
	})
	d.notify.SetOnChange(svc.SharesChanged)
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

	role, err := repo.Role(ctx)
	if err != nil {
		d.log.Error("fleet: read the role", "error", err)
	}
	d.log.Info("fleet ready", "role", role, "host_key", fleet.Fingerprint(d.identity.PublicKey()))
	return svc
}

// fleetChangeHooks marks the cached lists that background work changes (no REST write sees these changes). The
// hooks only mark; Notices.Mark never blocks.
func fleetChangeHooks(n *fleet.Notices, up *uptime.Service, c *certs.Service, b *builds.Service, sc *scanner.Service, errs *errorlog.Service) {
	up.SetOnChange(func() { n.Mark("list-uptime-monitors") })
	c.SetOnChange(func() { n.Mark("list-certificates") })
	b.SetOnChange(func() { n.Mark("list-builds") })
	sc.SetOnChange(func() { n.Mark("list-scanner-blocks") })
	errs.SetOnChange(func() { n.Mark("list-error-incidents") })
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
