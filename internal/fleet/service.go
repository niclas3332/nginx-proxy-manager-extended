package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

const settingsKey = "fleet.settings"

// Roles of an instance (kv fleet.role).
const (
	RoleOff        = "off"
	RoleController = "controller"
	RoleManaged    = "managed"
)

var (
	// ErrRoleInUse: the role cannot change while instances or a controller are attached.
	ErrRoleInUse = errors.New("fleet: remove all instances or the controller first")
	// ErrAdminHostRequired: a connection text needs an enabled admin host with a valid certificate.
	ErrAdminHostRequired = errors.New("fleet: an admin host with a valid certificate is required")
	// ErrPresetInvalid: unknown preset, or one that needs a resource.
	ErrPresetInvalid = errors.New("fleet: invalid preset")
	// ErrRoleInvalid: not a role that can be set by hand.
	ErrRoleInvalid = errors.New("fleet: invalid role")
	// ErrSettingsInvalid: a setting is out of range.
	ErrSettingsInvalid = errors.New("fleet: invalid settings")
	// ErrWrongRole: the operation needs another role.
	ErrWrongRole = errors.New("fleet: wrong role for this operation")
)

// Settings are the fleet settings (kv fleet.settings).
type Settings struct {
	Name                string `json:"name"`
	OfflineDelayMinutes int    `json:"offline_delay_minutes"`
}

// ServiceOptions configures the Service. Controller, Member and Socket may be nil in tests.
type ServiceOptions struct {
	Repo       *fleetstore.Repo
	Identity   ssh.Signer
	Controller *Controller
	Member     *Member
	Socket     *Socket
	Shares     *ShareApplier
	// Notices collects the cached lists changed on this instance (the member sends them to the controller).
	Notices *Notices
	Audit   *audit.Logger
	Now     func() time.Time
	// AdminHost returns the first domain of the enabled admin host with a valid, unexpired certificate.
	AdminHost func(ctx context.Context) (domain string, ok bool, err error)
	// OnAllowChanged gets the fleet allow list after every change on this controller (nil after the role went back to
	// off); the server sets scanner.SetSharedAllow. nil = none.
	OnAllowChanged func(cidrs []string)
	// MergeAllow adds entries to the local allow list and returns those that did not fit (scanner.MergeAllow); it keeps
	// the fleet allow list when the role goes back to off. nil = the entries are dropped.
	MergeAllow func(ctx context.Context, cidrs []string) (dropped []string, err error)
	// OnAllowHostsChanged gets the hostname entries of the fleet allow list after every change on this controller (nil
	// after the role went back to off); the server sets scanner.SetSharedHosts. nil = none.
	OnAllowHostsChanged func(names []string)
	// MergeAllowHosts adds hostnames to the local allow_hosts and returns those that did not fit
	// (scanner.MergeAllowHosts); it keeps the fleet list's hostnames when the role goes back to off. nil = dropped.
	MergeAllowHosts func(ctx context.Context, names []string) (dropped []string, err error)
	// Scanner is this instance's scanner for the fleet blocks of a controller (never-block check, the controller's own
	// copies). nil = no check and no copies on the controller.
	Scanner FleetScanner
	// BlockExpiryEvery is the period of the controller's fleet block expiry; default 30 s.
	BlockExpiryEvery time.Duration
	// LiveBudget is the longest a live call waits for the instances (default DefaultLiveBudget, 1.5 s).
	LiveBudget time.Duration
	// LiveCacheBytes caps the memory of the live cache (default 64 MiB).
	LiveCacheBytes int64
	// CacheMetrics counts the live cache lookups; nil = not counted.
	CacheMetrics CacheMetrics
	Log          *slog.Logger
}

// Service is the facade the REST operations and the server use.
type Service struct {
	o ServiceOptions
	// mu serializes role changes and connection text creation.
	mu sync.Mutex
	// shareMu serializes share choice updates (check and write).
	shareMu sync.Mutex
	// blockMu serializes fleet block changes (check and write).
	blockMu sync.Mutex
	// local queues the controller's own automatic blocks (ReportBlock runs under the scanner's lock); recheck asks
	// for the never-block check of the fleet blocks (RecheckFleetBlocks).
	local   chan queuedReport
	recheck chan struct{}
	// warnMu guards the times of the last rate-limited warnings.
	warnMu                      sync.Mutex
	lastFullWarn, lastLocalWarn int64
	// lc is the live cache of the controller side (nil without a controller).
	lc *liveCache
}

// NewService returns a Service.
func NewService(o ServiceOptions) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.BlockExpiryEvery <= 0 {
		o.BlockExpiryEvery = defaultBlockExpiry
	}
	if o.LiveBudget <= 0 {
		o.LiveBudget = DefaultLiveBudget
	}
	s := &Service{o: o, local: make(chan queuedReport, maxBlockReports), recheck: make(chan struct{}, 1)}
	if c := o.Controller; c != nil {
		sink := blockSink(s.acceptBlocks)
		c.blocks.Store(&sink)
		s.lc = newLiveCache(liveCacheOptions{
			fetch: func(ctx context.Context, r liveReq) (json.RawMessage, string) {
				return s.liveOne(ctx, r.op.Timeout, r.inst, r.target, r.body, r.caller)
			},
			connected: func(id string) bool {
				if id == LocalLiveID {
					return true
				}
				_, _, connected, ok := c.Lookup(id)
				return ok && connected
			},
			known: func(id string) bool {
				if id == LocalLiveID {
					return true
				}
				_, _, _, ok := c.Lookup(id)
				return ok
			},
			now: o.Now, maxBytes: o.LiveCacheBytes, metrics: o.CacheMetrics, log: o.Log,
		})
		c.live.Store(s.lc)
		// a change on the controller itself (the lists its services mark) ends its own fresh live answers, like a
		// changed notice of an instance
		o.Notices.onFire(func() { s.lc.invalidate(LocalLiveID) })
	}
	return s
}

// LiveCacheBytes is the memory the live cache holds (metric npme_fleet_cache_bytes); 0 without a controller.
func (s *Service) LiveCacheBytes() int64 {
	if s.lc == nil {
		return 0
	}
	return s.lc.Bytes()
}

// Controller returns the controller side (may be nil).
func (s *Service) Controller() *Controller { return s.o.Controller }

// Member returns the managed side (may be nil).
func (s *Service) Member() *Member { return s.o.Member }

// Notices returns the change collector of this instance (may be nil).
func (s *Service) Notices() *Notices { return s.o.Notices }

// Socket returns the fleet socket (may be nil).
func (s *Service) Socket() *Socket { return s.o.Socket }

// SetAPI sets the REST handler that serves requests from a controller.
func (s *Service) SetAPI(h http.Handler) {
	if s.o.Member != nil {
		s.o.Member.SetAPI(h)
	}
}

// SharesChanged tells the controller that shared objects changed.
func (s *Service) SharesChanged() {
	if s.o.Controller != nil {
		s.o.Controller.SharesChanged()
	}
}

// StatusChanged tells the controller that monitors or status pages changed (a status feed run follows in 2 s).
func (s *Service) StatusChanged() {
	if s.o.Controller != nil {
		s.o.Controller.StatusChanged()
	}
}

// IsManaged reports whether the object is a copy shared by the controller.
func (s *Service) IsManaged(ctx context.Context, kind, id string) bool {
	return s.o.Shares != nil && s.o.Shares.IsManaged(ctx, kind, id)
}

// Run runs the controller and member side until ctx ends.
func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	if s.o.Controller != nil {
		wg.Add(3)
		go func() { defer wg.Done(); s.o.Controller.Run(ctx) }()
		go func() { defer wg.Done(); s.runBlocks(ctx) }()
		go func() { defer wg.Done(); s.lc.run(ctx) }()
	}
	if s.o.Member != nil {
		wg.Add(1)
		go func() { defer wg.Done(); s.o.Member.Run(ctx) }()
	}
	wg.Wait()
}

func (s *Service) audit(ctx context.Context, actor authz.Principal, action string, details map[string]any) {
	if s.o.Audit == nil {
		return
	}
	_ = s.o.Audit.Record(ctx, actor, auditIP(ctx), action, "fleet", "", details)
}

// Role returns off, controller or managed.
func (s *Service) Role(ctx context.Context) (string, error) { return s.o.Repo.Role(ctx) }

// SetRole switches between off and controller. Leaving controller with instances, or managed with a
// controller, is ErrRoleInUse. dry_run callers validate with the same function and pass dry = true.
func (s *Service) SetRole(ctx context.Context, actor authz.Principal, role string, dry bool) error {
	if role != RoleOff && role != RoleController {
		return ErrRoleInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.o.Repo.Role(ctx)
	if err != nil {
		return err
	}
	if cur == role {
		return nil
	}
	switch cur {
	case RoleController:
		list, err := s.o.Repo.ListInstances(ctx)
		if err != nil {
			return err
		}
		if len(list) > 0 {
			return fmt.Errorf("%w: %d instance(s) attached", ErrRoleInUse, len(list))
		}
	case RoleManaged:
		var mem Membership
		ok, err := s.o.Repo.GetJSON(ctx, membershipKey, &mem)
		if err != nil {
			return err
		}
		if ok {
			return fmt.Errorf("%w: this instance is managed by %q", ErrRoleInUse, mem.ControllerName)
		}
	}
	if dry {
		return nil
	}
	details := map[string]any{} // the role change audit entry (plus how the fleet allow list was kept)
	if role == RoleOff {
		// Back to off: move the fleet allow list into the local one, then drop the fleet tables and the fleet.* kv keys
		// (the identity stays), so an older npme can back up and restore this database again.
		keep, kerr := s.keepAllowLocked(ctx, cur)
		err = kerr
		if err == nil {
			err = s.o.Repo.ResetIf(ctx, cur)
		}
		maps.Copy(details, keep)
		if err == nil {
			s.resetDelay()
			s.allowReset(cur)
			if s.o.Shares != nil {
				s.o.Shares.resetRules(ctx) // the own rules apply again; the overrides are deleted
			}
		}
	} else {
		// The fleet tables exist only while the role is not off.
		if err = s.o.Repo.EnsureTables(ctx); err == nil {
			err = s.o.Repo.SetRoleIf(ctx, cur, role)
		}
		if err == nil && s.o.Controller != nil {
			// a Reset since the last settings update may have left another delay in memory
			if st, serr := s.Settings(ctx); serr == nil {
				s.o.Controller.SetOfflineDelay(time.Duration(st.OfflineDelayMinutes) * time.Minute)
			}
		}
	}
	if err != nil {
		if errors.Is(err, fleetstore.ErrRoleChanged) {
			return fmt.Errorf("%w: the role changed meanwhile, try again", ErrRoleInUse)
		}
		return err
	}
	details["from"], details["to"] = cur, role
	s.audit(ctx, actor, "fleet.role_changed", details)
	return nil
}

// resetDelay applies the default offline delay after a Reset deleted the settings.
func (s *Service) resetDelay() {
	if s.o.Controller != nil {
		s.o.Controller.SetOfflineDelay(DefaultOfflineDelay)
	}
	if s.o.Member != nil {
		s.o.Member.SetOfflineDelay(DefaultOfflineDelay)
	}
}

// Settings returns the stored settings with defaults.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	st := Settings{OfflineDelayMinutes: int(DefaultOfflineDelay / time.Minute)}
	var stored Settings
	ok, err := s.o.Repo.GetJSON(ctx, settingsKey, &stored)
	if err != nil {
		return st, err
	}
	if ok {
		st.Name = stored.Name
		if stored.OfflineDelayMinutes >= 1 && stored.OfflineDelayMinutes <= 60 {
			st.OfflineDelayMinutes = stored.OfflineDelayMinutes
		}
	}
	return st, nil
}

// Name is this instance's display name in the fleet.
func (s *Service) Name(ctx context.Context) string {
	if st, err := s.Settings(ctx); err == nil && st.Name != "" {
		return st.Name
	}
	return "npme"
}

// UpdateSettings stores the settings (name nil keeps it) and applies the offline delay.
func (s *Service) UpdateSettings(ctx context.Context, actor authz.Principal, name *string, delayMinutes int, dry bool) (Settings, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return st, err
	}
	if delayMinutes < 1 || delayMinutes > 60 {
		return st, fmt.Errorf("%w: offline_delay_minutes must be 1-60", ErrSettingsInvalid)
	}
	st.OfflineDelayMinutes = delayMinutes
	if name != nil {
		n := strings.TrimSpace(*name)
		if n != "" && !validName(n) {
			return st, fmt.Errorf("%w: %w", ErrSettingsInvalid, ErrNameInvalid)
		}
		st.Name = n
	}
	if dry {
		return st, nil
	}
	if err := s.o.Repo.PutJSON(ctx, settingsKey, st); err != nil {
		return st, err
	}
	d := time.Duration(st.OfflineDelayMinutes) * time.Minute
	if s.o.Controller != nil {
		s.o.Controller.SetOfflineDelay(d)
	}
	if s.o.Member != nil {
		s.o.Member.SetOfflineDelay(d)
	}
	s.audit(ctx, actor, "settings.fleet_updated", map[string]any{"name": st.Name, "offline_delay_minutes": st.OfflineDelayMinutes})
	return st, nil
}

// CreateConnText creates the one-time connection text for the controller. The role must be off or managed.
func (s *Service) CreateConnText(ctx context.Context, actor authz.Principal, preset string, dry bool) (string, time.Time, error) {
	if preset == "" {
		preset = defaultPreset
	}
	if err := ValidPreset(preset); err != nil {
		return "", time.Time{}, fmt.Errorf("%w: %w", ErrPresetInvalid, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	role, err := s.o.Repo.Role(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	switch role {
	case RoleController:
		return "", time.Time{}, fmt.Errorf("%w: this instance is a controller", ErrRoleInUse)
	case RoleManaged:
		return "", time.Time{}, ErrWrongRole
	}
	if s.o.AdminHost == nil {
		return "", time.Time{}, ErrAdminHostRequired
	}
	domain, ok, err := s.o.AdminHost(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if !ok || domain == "" {
		return "", time.Time{}, ErrAdminHostRequired
	}
	if dry {
		return "", time.Time{}, nil
	}
	secret, p, err := NewPairing(ctx, s.o.Repo, s.o.Now(), preset)
	if err != nil {
		return "", time.Time{}, err
	}
	text := ConnText{URL: "https://" + domain + "/api/fleet/connect", HostKeyFP: Fingerprint(s.o.Identity.PublicKey()), Secret: secret}.Encode()
	s.audit(ctx, actor, "fleet.pairing_created", map[string]any{"preset": preset, "expires_at": p.ExpiresAt})
	return text, p.ExpiresAt, nil
}

// RemoveController is DELETE /fleet/controller.
func (s *Service) RemoveController(ctx context.Context, actor authz.Principal) error {
	if s.o.Member == nil {
		return ErrNotManaged
	}
	return s.o.Member.RemoveController(ctx, actor)
}

// UpdateController replaces the rights of the controller (managed only).
func (s *Service) UpdateController(ctx context.Context, actor authz.Principal, preset string, dry bool) error {
	if err := ValidPreset(preset); err != nil {
		return fmt.Errorf("%w: %w", ErrPresetInvalid, err)
	}
	if s.o.Member == nil {
		return ErrNotManaged
	}
	if _, ok := s.o.Member.Membership(); !ok {
		return ErrNotManaged
	}
	if dry {
		return nil
	}
	return s.o.Member.SetPreset(ctx, actor, preset)
}

// ControllerView is the controller part of the overview.
type ControllerView struct {
	Instances []InstanceStatus
	// ControllerAddresses are the distinct addresses the instances see this controller connect from (goal 11).
	ControllerAddresses []ControllerAddress
}

// ManagedView is the managed part of the overview.
type ManagedView struct {
	ControllerName string
	ControllerFP   string
	Connected      bool
	Since          time.Time // when the controller was paired
	LastSeen       time.Time // zero = not since start
	Preset         string
	Offline        bool
	Duty           bool
	OnlySelfCut    bool
	Peers          []PeerStatus
	// ControllerAddr is the controller's address as this instance saw it at the last connect (empty when unknown).
	ControllerAddr string
}

// Overview is the state for the Fleet page.
type Overview struct {
	Role       string
	Settings   Settings
	Controller *ControllerView
	Managed    *ManagedView
}

// Overview returns the page state.
func (s *Service) Overview(ctx context.Context) (Overview, error) {
	role, err := s.o.Repo.Role(ctx)
	if err != nil {
		return Overview{}, err
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return Overview{}, err
	}
	ov := Overview{Role: role, Settings: st}
	switch role {
	case RoleController:
		ov.Controller = &ControllerView{Instances: []InstanceStatus{}, ControllerAddresses: []ControllerAddress{}}
		if s.o.Controller != nil {
			ov.Controller.Instances = s.o.Controller.Status()
			ov.Controller.ControllerAddresses = s.o.Controller.ControllerAddresses()
		}
	case RoleManaged:
		if s.o.Member == nil {
			break
		}
		mem, ok := s.o.Member.Membership()
		if !ok {
			break
		}
		ms := s.o.Member.Status()
		v := &ManagedView{
			ControllerName: mem.ControllerName, Connected: ms.Connected, Since: mem.CreatedAt, LastSeen: ms.ControllerSeen,
			Preset: mem.Preset, Offline: ms.ControllerOffline, Duty: ms.Duty, OnlySelfCut: ms.OnlySelfCut, Peers: ms.Peers,
			ControllerAddr: ControllerAddr(ctx, s.o.Repo),
		}
		if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(mem.ControllerKey)); err == nil {
			v.ControllerFP = Fingerprint(k)
		}
		ov.Managed = v
	}
	return ov, nil
}

// Reconnect drops the connection of an instance and dials again.
func (s *Service) Reconnect(ctx context.Context, id string) error {
	if s.o.Controller == nil {
		return ErrWrongRole
	}
	if _, err := s.o.Repo.GetInstance(ctx, id); err != nil {
		return err
	}
	s.o.Controller.Reconnect(id)
	return nil
}

func (s *Service) needController(ctx context.Context) (*Controller, error) {
	if s.o.Controller == nil {
		return nil, ErrWrongRole
	}
	role, err := s.o.Repo.Role(ctx)
	if err != nil {
		return nil, err
	}
	if role != RoleController {
		return nil, ErrWrongRole
	}
	return s.o.Controller, nil
}

// AddInstance pairs an instance (controller role only). A dry run only checks the text and the name.
func (s *Service) AddInstance(ctx context.Context, actor authz.Principal, text, name string, dry bool) (fleetstore.Instance, error) {
	c, err := s.needController(ctx)
	if err != nil {
		return fleetstore.Instance{}, err
	}
	if dry {
		if _, err := ParseConnText(text); err != nil {
			return fleetstore.Instance{}, err
		}
		if n := strings.TrimSpace(name); n != "" && !validName(n) {
			return fleetstore.Instance{}, ErrNameInvalid
		}
		return fleetstore.Instance{}, nil
	}
	// Held across the pairing so SetRole(off) cannot pass its instance count before the row exists.
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err = s.needController(ctx)
	if err != nil {
		return fleetstore.Instance{}, err
	}
	return c.Add(ctx, actor, text, name)
}

// UpdateInstance renames an instance and/or changes its priority.
func (s *Service) UpdateInstance(ctx context.Context, actor authz.Principal, id string, name *string, priority *int, dry bool) error {
	c, err := s.needController(ctx)
	if err != nil {
		return err
	}
	if dry {
		if _, err := s.o.Repo.GetInstance(ctx, id); err != nil {
			return err
		}
		if name != nil && !validName(strings.TrimSpace(*name)) {
			return ErrNameInvalid
		}
		if priority != nil && *priority < 1 {
			return ErrPriorityInvalid
		}
		return nil
	}
	return c.Update(ctx, actor, id, name, priority)
}

// RemoveInstance removes an instance from the fleet.
func (s *Service) RemoveInstance(ctx context.Context, actor authz.Principal, id string, dry bool) error {
	c, err := s.needController(ctx)
	if err != nil {
		return err
	}
	if dry {
		_, err := s.o.Repo.GetInstance(ctx, id)
		return err
	}
	return c.Remove(ctx, actor, id)
}
