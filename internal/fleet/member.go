package fleet

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/transport"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

const (
	membershipKey = "fleet.membership"
	peersKey      = "fleet.peers"
	defaultPreset = "full-admin"

	defaultHeartbeatEvery = 15 * time.Second
	defaultDecideEvery    = 5 * time.Second
	defaultHealthEvery    = 30 * time.Second
	defaultHealthPoll     = 5 * time.Second
	defaultRefusedBackoff = 5 * time.Minute
	noticeOpenTimeout     = 15 * time.Second
	noticeWriteTimeout    = 15 * time.Second
	leaveCloseDelay       = time.Second
	loadTimeout           = 5 * time.Second
	removeTimeout         = 30 * time.Second
	maxPeersBody          = 1 << 20
	maxPeers              = 1000
	maxPeerField          = 200
)

// ErrNotManaged: the instance has no controller.
var ErrNotManaged = errors.New("fleet: this instance is not managed")

// MemberOptions configures a Member. Zero timings use the defaults.
type MemberOptions struct {
	Repo     *fleetstore.Repo
	Identity ssh.Signer
	Tokens   *authz.Tokens
	// API is the REST handler for requests from the controller; it can also be set later with SetAPI.
	API http.Handler
	// WithPrincipal marks a request context as authenticated (api.WithInProcessPrincipal).
	WithPrincipal func(context.Context, authz.Principal) context.Context
	Events        events.Publisher
	Audit         *audit.Logger
	Now           func() time.Time
	Log           *slog.Logger
	Version       string
	// Name returns this instance's display name (sent at pairing; the controller may rename it).
	Name func(ctx context.Context) string
	// AdminUserID returns the user the fleet token is created for.
	AdminUserID func(ctx context.Context) (string, error)
	// Health returns the current health report; Version is filled in when empty.
	Health func(ctx context.Context) Health
	// HTTPClient is used for the WebSocket dial to peers; nil = TLS verified, env proxies.
	HTTPClient *http.Client
	// OnPeerAddrs gets the addresses of the other instances as this instance sees them on their peer connections
	// (see PeerAddrSeen) after every change, from Run; the server adds them to the automatic fleet addresses
	// (AutoSet.SetPeers). nil = none. It must not block.
	OnPeerAddrs func(addrs []string)
	// Shares keeps the copies of the controller's shared objects; nil = /fleet/shares answers 404.
	Shares *ShareApplier
	// Notices collects the cached lists that changed here; the notice channel sends them as changed lines. nil = none.
	Notices *Notices
	// MergeAllow adds entries to the local allow list and returns those that did not fit (scanner.MergeAllow); the
	// controller removal keeps the allow list copy with it. nil = the copy's entries are dropped.
	MergeAllow func(ctx context.Context, cidrs []string) (dropped []string, err error)
	// MergeAllowHosts adds hostnames to the local allow_hosts and returns those that did not fit
	// (scanner.MergeAllowHosts); the removal of the controller keeps the copy's hostnames with it. nil = dropped.
	MergeAllowHosts func(ctx context.Context, names []string) (dropped []string, err error)
	// Probes runs the checks of the controller's monitors (the uptime remote runner, also Shares' ProbeTarget): it runs
	// while a controller connection is up, its results go out on the notice channel. nil = none.
	Probes ProbeRunner
	// StatusEntries holds the remote entries of this instance's status pages: the controller reads them and stores
	// their feeds (GET /fleet/status-entries, PUT /fleet/status-feeds). nil = both answer 404.
	StatusEntries *StatusEntries
	// StatusUptime gives the public snapshots of this instance's monitors (POST /fleet/status-snapshot). nil = 404.
	StatusUptime StatusUptime
	// Sweep gives this instance's host sweep reports: up to 500 go to the controller every SweepEvery (default 5 s)
	// while a controller connection is up. nil = none.
	Sweep      SweepSource
	SweepEvery time.Duration
	// CaptchaSecret gives this instance's captcha provider, site key and secret to the controller (POST
	// /fleet/captcha-secret, copy-captcha-secret). nil = 404.
	CaptchaSecret CaptchaSource

	OfflineDelay   time.Duration // before fleet.controller_offline; default 3 min
	HeartbeatEvery time.Duration // peer heartbeats; default 15 s
	AliveWindow    time.Duration // a peer heard within this window is alive; default 45 s
	DecideEvery    time.Duration // alert decision; default 5 s
	HealthEvery    time.Duration // health report even without a change; default 30 s
	HealthPoll     time.Duration // how often the health is read to send changes; default 5 s
	BackoffMin     time.Duration // first peer redial delay; default 1 s
	BackoffMax     time.Duration // default 60 s
	StableAfter    time.Duration // a peer connection up this long resets the backoff; default 30 s
	// RefusedBackoff is the wait after a peer refused this instance (key not accepted, not open, rate limited) once
	// the quick tries are used up (refusedQuickTries); default 5 min
	RefusedBackoff time.Duration
}

// Heartbeat is one JSON line on a peer channel (§8.5). Times are unix ms of the sender's clock;
// ControllerSeenAt 0 = never.
type Heartbeat struct {
	From             string   `json:"from"`
	ControllerSeenAt int64    `json:"controller_seen_at"`
	Sees             []string `json:"sees"`
	At               int64    `json:"at"`
}

// Member is the managed-instance side of the fleet: it accepts the controller connection, sends health
// reports, keeps heartbeat connections to the other instances and raises the controller/peer offline alerts.
type Member struct {
	o        MemberOptions
	mux      *http.ServeMux
	selfFP   string
	changed  chan struct{} // membership or peers changed; Run re-syncs its peer dialers
	baseCtx  context.Context
	baseStop context.CancelFunc

	opMu sync.Mutex // serializes Pair, peers updates, removal and the alert decision

	mu        sync.Mutex
	api       http.Handler
	loaded    bool
	start     time.Time
	delay     time.Duration
	mem       *Membership
	ctrlKey   []byte // wire form of the controller key
	peers     []Peer
	peerByFP  map[string]string // fingerprint → peer id (self excluded)
	selfID    string
	selfPrio  int
	ctrlConns map[*transport.Conn]struct{}
	ctrlSeen  time.Time // last contact with the controller (zero = never)
	peerConns map[*transport.Conn]peerConnInfo
	heard     map[string]PeerState
	// peerAddrs are the addresses of the listed peers as this instance saw them (peeraddrs.go); addrC tells Run to
	// publish them (OnPeerAddrs)
	peerAddrs  map[string]peerSeen
	addrC      chan struct{}
	last       Decision
	pubOffline bool
	pubPeers   map[string]bool

	// probesArmed: a controller connection reconciled (compatible version); the probes run while it is set
	probesArmed bool

	// reports are the automatic blocks for the controller (ReportBlock; at most maxBlockReports); reportC signals new ones
	repMu   sync.Mutex
	reports []queuedReport
	reportC chan struct{}
	// healthNow asks the notice loop to send a health report at once (the preset changed: the controller drops the
	// live answers made with the old rights without waiting for the next poll)
	healthNow chan struct{}
}

type peerConnInfo struct{ id, fp string }

// NewMember returns a Member; Run starts its background work.
func NewMember(o MemberOptions) *Member {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Events == nil {
		o.Events = events.Nop{}
	}
	if o.WithPrincipal == nil {
		o.WithPrincipal = func(ctx context.Context, _ authz.Principal) context.Context { return ctx }
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&o.OfflineDelay, DefaultOfflineDelay)
	def(&o.HeartbeatEvery, defaultHeartbeatEvery)
	def(&o.AliveWindow, DefaultAliveWindow)
	def(&o.DecideEvery, defaultDecideEvery)
	def(&o.HealthEvery, defaultHealthEvery)
	def(&o.HealthPoll, defaultHealthPoll)
	def(&o.BackoffMin, defaultBackoffMin)
	def(&o.BackoffMax, defaultBackoffMax)
	def(&o.StableAfter, defaultStableAfter)
	def(&o.RefusedBackoff, defaultRefusedBackoff)
	def(&o.SweepEvery, defaultSweepEvery)

	base, stop := context.WithCancel(context.Background())
	m := &Member{
		o: o, changed: make(chan struct{}, 1), reportC: make(chan struct{}, 1), healthNow: make(chan struct{}, 1), baseCtx: base, baseStop: stop,
		api: o.API, start: o.Now(), delay: o.OfflineDelay,
		peerByFP: map[string]string{}, ctrlConns: map[*transport.Conn]struct{}{},
		peerConns: map[*transport.Conn]peerConnInfo{}, heard: map[string]PeerState{}, pubPeers: map[string]bool{},
		peerAddrs: map[string]peerSeen{}, addrC: make(chan struct{}, 1),
	}
	if o.Identity != nil {
		m.selfFP = Fingerprint(o.Identity.PublicKey())
	}
	m.mux = http.NewServeMux()
	m.mux.HandleFunc("PUT /fleet/peers", m.putPeers)
	m.mux.HandleFunc("POST /fleet/leave", m.leave)
	if o.Shares != nil {
		o.Shares.setSelf(m.selfName, m.SelfID)
		o.Shares.setController(m.controllerName)
		m.mux.HandleFunc("GET /fleet/shares", m.getShares)
		m.mux.HandleFunc("PUT /fleet/shares", m.putShares)
		// probes are applied only while the fleet token holds uptime:write on all resources
		o.Shares.setCanProbe(func(ctx context.Context) (bool, error) { return m.holdsGlobal(ctx, authz.ScopeUptimeWrite) })
		// the allow list only while it holds settings:write on all resources (the right to edit allow_cidrs here)
		o.Shares.setCanAllow(func(ctx context.Context) (bool, error) { return m.holdsGlobal(ctx, authz.ScopeSettingsWrite) })
		// fleet blocks only while it holds scanner:write on all resources (the right to block addresses here)
		o.Shares.setCanBlock(func(ctx context.Context) (bool, error) { return m.holdsGlobal(ctx, authz.ScopeScannerWrite) })
	}
	if o.Probes != nil {
		m.mux.HandleFunc("POST /fleet/probes/check", m.probeCheck)
	}
	if o.StatusEntries != nil {
		m.mux.HandleFunc("GET /fleet/status-entries", m.statusEntriesGet)
		m.mux.HandleFunc("PUT /fleet/status-feeds", m.statusFeedsPut)
	}
	if o.StatusUptime != nil {
		m.mux.HandleFunc("POST /fleet/status-snapshot", m.statusSnapshot)
	}
	if o.CaptchaSecret != nil {
		m.mux.HandleFunc("POST /fleet/captcha-secret", m.captchaSecret)
	}
	return m
}

// selfName is this instance's name in the fleet: its entry in the peer list (the controller may have renamed
// it), else MemberOptions.Name.
func (m *Member) selfName(ctx context.Context) string {
	m.mu.Lock()
	for _, p := range m.peers {
		if p.HostKey == m.selfFP && m.selfFP != "" {
			m.mu.Unlock()
			return p.Name
		}
	}
	m.mu.Unlock()
	if m.o.Name != nil {
		return m.o.Name(ctx)
	}
	return ""
}

// SelfID is this instance's ID in the controller's peer list ("" until the controller sent a list naming it).
func (m *Member) SelfID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.selfID
}

// SetAPI sets the REST handler for requests from the controller.
func (m *Member) SetAPI(h http.Handler) {
	m.mu.Lock()
	m.api = h
	m.mu.Unlock()
}

// SetOfflineDelay changes the delay before fleet.controller_offline.
func (m *Member) SetOfflineDelay(d time.Duration) {
	if d <= 0 {
		d = DefaultOfflineDelay
	}
	m.mu.Lock()
	m.delay = d
	m.mu.Unlock()
}

func (m *Member) signal() {
	select {
	case m.changed <- struct{}{}:
	default:
	}
}

// Load reads the membership and the peer list from kv into memory. Run calls it; call it before the fleet
// socket serves when Run starts later. Without a membership it revokes every fleet token left over from a
// removal that did not finish.
func (m *Member) Load(ctx context.Context) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	var mem Membership
	ok, err := m.o.Repo.GetJSON(ctx, membershipKey, &mem)
	if err != nil {
		return err
	}
	if !ok {
		if n, err := m.o.Tokens.RevokeAllFleet(ctx); err != nil {
			return err
		} else if n > 0 {
			m.o.Log.Warn("fleet: revoked fleet tokens left over without a controller", "count", n)
		}
	}
	if ok && m.o.Tokens != nil {
		if err := m.recreateTokenLocked(ctx, &mem); err != nil {
			return err
		}
	}
	var peers []Peer
	if _, err := m.o.Repo.GetJSON(ctx, peersKey, &peers); err != nil {
		return err
	}
	if m.o.Shares != nil {
		if err := m.o.Shares.loadAllow(ctx); err != nil {
			return err
		}
		if err := m.o.Shares.loadRules(ctx); err != nil {
			return err
		}
	}
	m.mu.Lock()
	if ok {
		m.setMembershipLocked(&mem)
	} else {
		m.setMembershipLocked(nil)
	}
	m.setPeersLocked(peers)
	m.loaded = true
	m.mu.Unlock()
	if ok && m.o.Shares != nil {
		m.o.Shares.recheckAllow(ctx)  // the start applied the stored copy; the fleet token may have lost settings:write
		m.o.Shares.recheckRules(ctx)  // the same for the blocking rules copy
		m.o.Shares.recheckBlocks(ctx) // and the fleet blocks (scanner:write)
	}
	m.signal()
	return nil
}

// recreateTokenLocked gives a membership whose fleet token is gone (a restored backup does not hold the token the
// membership names) a new token with the grants of its preset. Caller holds opMu.
func (m *Member) recreateTokenLocked(ctx context.Context, mem *Membership) error {
	if _, err := m.o.Tokens.PrincipalFor(ctx, mem.TokenID, "fleet"); !errors.Is(err, authz.ErrTokenInvalid) {
		return nil // valid, or a read error that must not replace a good token
	}
	grants, err := presetGrants(cmp.Or(mem.Preset, defaultPreset))
	if err != nil {
		return err
	}
	createdBy := ""
	if m.o.AdminUserID != nil {
		if createdBy, err = m.o.AdminUserID(ctx); err != nil {
			return err
		}
	}
	tok, err := m.o.Tokens.CreateFleet(ctx, "Fleet controller "+mem.ControllerName, createdBy, grants)
	if err != nil {
		return err
	}
	next := *mem
	next.TokenID = tok.ID
	if err := m.o.Repo.PutJSON(ctx, membershipKey, next); err != nil {
		_ = m.o.Tokens.RevokeFleet(context.WithoutCancel(ctx), tok.ID)
		return err
	}
	*mem = next
	m.o.Log.Warn("fleet: the controller's token was missing (restored backup?); created a new one")
	return nil
}

func (m *Member) ensureLoaded() {
	m.mu.Lock()
	loaded := m.loaded
	m.mu.Unlock()
	if loaded {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
	defer cancel()
	if err := m.Load(ctx); err != nil {
		m.o.Log.Error("fleet: load membership", "error", err)
	}
}

func (m *Member) setMembershipLocked(mem *Membership) {
	m.mem, m.ctrlKey = nil, nil
	if mem == nil {
		return
	}
	cp := *mem
	m.mem = &cp
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(mem.ControllerKey))
	if err != nil {
		m.o.Log.Error("fleet: stored controller key is invalid; remove the controller and pair again", "error", err)
		return
	}
	m.ctrlKey = key.Marshal()
}

func (m *Member) setPeersLocked(peers []Peer) {
	m.peers = append([]Peer(nil), peers...)
	m.peerByFP = map[string]string{}
	m.selfID, m.selfPrio = "", 0
	listed := map[string]bool{}
	for _, p := range peers {
		if p.HostKey == m.selfFP {
			m.selfID, m.selfPrio = p.ID, p.Priority
			continue
		}
		m.peerByFP[p.HostKey] = p.ID
		listed[p.ID] = true
	}
	for id := range m.heard {
		if !listed[id] {
			delete(m.heard, id)
		}
	}
	if m.prunePeerAddrsLocked() {
		m.signalPeerAddrs()
	}
}

// AuthKey decides about a key on the fleet socket: the controller key → "controller", the fleet key of a
// listed peer → "peer". It only reads memory (after the first load), so it has no side effects.
func (m *Member) AuthKey(key ssh.PublicKey) (string, bool) {
	m.ensureLoaded()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mem == nil {
		return "", false
	}
	if m.ctrlKey != nil && bytes.Equal(key.Marshal(), m.ctrlKey) {
		return "controller", true
	}
	if _, ok := m.peerByFP[Fingerprint(key)]; ok {
		return "peer", true
	}
	return "", false
}

func presetGrants(id string) ([]authz.Grant, error) {
	for _, p := range authz.Presets {
		if p.ID != id {
			continue
		}
		for _, g := range p.Grants {
			if g.ID == "" {
				return nil, fmt.Errorf("fleet: preset %q needs a resource and cannot be used for a fleet token", id)
			}
		}
		return append([]authz.Grant(nil), p.Grants...), nil
	}
	return nil, fmt.Errorf("fleet: unknown preset %q", id)
}

func (m *Member) audit(ctx context.Context, actor authz.Principal, action string, details map[string]any) {
	if m.o.Audit == nil {
		return
	}
	if err := m.o.Audit.Record(ctx, actor, auditIP(ctx), action, "fleet", "", details); err != nil {
		m.o.Log.Error("fleet: audit", "action", action, "error", err)
	}
}

var systemActor = authz.Principal{Kind: authz.PrincipalSystem, Label: "fleet"}

// Pair is SocketOptions.Pair: it creates the fleet token with the grants of the pairing's preset, stores the
// membership and makes this instance a managed instance.
func (m *Member) Pair(ctx context.Context, req PairRequest) (PairResponse, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	p, ok := PairingFrom(ctx)
	if !ok {
		return PairResponse{}, ErrPairingInvalid
	}
	role, err := m.o.Repo.Role(ctx)
	if err != nil {
		return PairResponse{}, err
	}
	switch role {
	case RoleManaged:
		return PairResponse{}, ErrAlreadyManaged
	case RoleController:
		return PairResponse{}, fmt.Errorf("%w: this instance is a controller", ErrRoleInUse)
	}
	preset := cmp.Or(p.Preset, defaultPreset)
	grants, err := presetGrants(preset)
	if err != nil {
		return PairResponse{}, err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.ControllerKey))
	if err != nil {
		return PairResponse{}, fmt.Errorf("fleet: invalid controller key: %w", err)
	}
	name := strings.TrimSpace(req.ControllerName)
	if !validName(name) {
		name = "controller"
	}
	createdBy := ""
	if m.o.AdminUserID != nil {
		if createdBy, err = m.o.AdminUserID(ctx); err != nil {
			return PairResponse{}, err
		}
	}
	tok, err := m.o.Tokens.CreateFleet(ctx, "Fleet controller "+name, createdBy, grants)
	if err != nil {
		return PairResponse{}, err
	}
	now := m.o.Now()
	mem := Membership{
		ControllerName: name, ControllerKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		TokenID: tok.ID, Preset: preset, CreatedAt: now.UTC(),
	}
	// The fleet tables exist only while the role is not off. Tables left by a pairing that failed below are
	// dropped at the next start while the role is still off.
	err = m.o.Repo.EnsureTables(ctx)
	if err == nil {
		err = m.o.Repo.PutJSON(ctx, membershipKey, mem)
	}
	if err == nil {
		err = m.o.Repo.DeleteKey(ctx, peersKey)
	}
	if err == nil {
		err = m.o.Repo.SetRoleIf(ctx, "off", "managed")
		if errors.Is(err, fleetstore.ErrRoleChanged) {
			err = fmt.Errorf("%w: the role changed while pairing", ErrRoleInUse)
		}
	}
	if err != nil {
		// Role was off when this pairing began (checked above under opMu), so there was no membership or
		// peer list before: removing what this call wrote restores the prior state.
		_ = m.o.Repo.DeleteKey(context.WithoutCancel(ctx), membershipKey)
		_ = m.o.Tokens.RevokeFleet(context.WithoutCancel(ctx), tok.ID)
		return PairResponse{}, err
	}
	m.mu.Lock()
	m.setMembershipLocked(&mem)
	m.setPeersLocked(nil)
	m.loaded = true
	m.ctrlSeen = now
	m.mu.Unlock()
	m.signal()
	m.audit(ctx, systemActor, "fleet.paired", map[string]any{"controller": name, "preset": preset})
	m.o.Log.Info("fleet: this instance is now managed", "controller", name)

	resp := PairResponse{Version: m.o.Version, HostKeyFP: m.selfFP}
	if m.o.Name != nil {
		resp.InstanceName = m.o.Name(ctx)
	}
	return resp, nil
}

// RemoveController ends the membership: it revokes the fleet token (and the tokens it created), turns shared copies
// into normal local objects, drops the fleet tables, deletes the fleet.* kv keys (membership, peers, role, settings;
// the identity stays) and closes every fleet connection.
func (m *Member) RemoveController(ctx context.Context, actor authz.Principal) error {
	conns, err := m.removeController(ctx, actor)
	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

// removeController does the work of RemoveController and returns the connections to close. It first drops
// the controller from memory (AuthKey refuses its key at once), then revokes the fleet token, then drops the fleet
// tables and the fleet.* kv keys (Reset). It runs on a context detached from the caller (the leave
// request dies with the controller connection). A retry after a failed step finishes the job: the
// membership is read from kv when memory has none, and Load revokes fleet tokens left without a membership.
func (m *Member) removeController(ctx context.Context, actor authz.Principal) ([]*transport.Conn, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), removeTimeout)
	defer cancel()
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	var mem Membership
	if m.mem != nil {
		mem = *m.mem
	}
	conns := make([]*transport.Conn, 0, len(m.ctrlConns)+len(m.peerConns))
	for c := range m.ctrlConns {
		conns = append(conns, c)
	}
	for c := range m.peerConns {
		conns = append(conns, c)
	}
	m.setMembershipLocked(nil)
	m.setPeersLocked(nil)
	m.heard = map[string]PeerState{}
	m.ctrlSeen = time.Time{}
	m.last = Decision{}
	pubOffline, pubPeers := m.pubOffline, m.pubPeers
	m.pubOffline, m.pubPeers = false, map[string]bool{}
	m.mu.Unlock()
	if m.o.Shares != nil {
		m.o.Shares.dropProbes() // no checks for a controller that is gone
	}
	m.signal()
	if pubOffline {
		m.o.Events.Resolve(events.FleetControllerOffline, "controller")
	}
	for id := range pubPeers {
		m.o.Events.Resolve(events.FleetPeerOffline, id)
	}

	if mem.TokenID == "" { // memory empty: a retry after a failed removal, or not managed
		ok, err := m.o.Repo.GetJSON(ctx, membershipKey, &mem)
		if err != nil {
			return conns, err
		}
		if !ok {
			role, err := m.o.Repo.Role(ctx)
			if err != nil {
				return conns, err
			}
			if role != "managed" {
				if _, err := m.o.Tokens.RevokeAllFleet(ctx); err != nil {
					return conns, err
				}
				return conns, ErrNotManaged
			}
		}
	}
	var keep map[string]any
	for _, step := range []func() error{
		func() error { _, err := m.o.Tokens.RevokeAllFleet(ctx); return err },
		// the allow list copy becomes local entries (up to 100) before Reset deletes it
		func() error { var err error; keep, err = m.keepAllow(ctx); return err },
		// drops the tables first (copies become normal objects), then deletes membership, peers, role (= off) and
		// settings in one statement, so a failed step leaves the membership for a retry
		func() error { return m.o.Repo.Reset(ctx, true) },
	} {
		if err := step(); err != nil {
			m.o.Log.Error("fleet: controller removal did not finish; remove the controller again", "error", err)
			return conns, err
		}
	}
	if m.o.Shares != nil {
		m.o.Shares.setAllowMem(nil) // the copy is gone: the scanner drops its entries (they are local now)
		m.o.Shares.resetRules(ctx)  // the own rules apply again; the overrides are deleted
	}
	m.SetOfflineDelay(DefaultOfflineDelay) // the settings are gone
	details := map[string]any{"controller": mem.ControllerName}
	maps.Copy(details, keep)
	m.audit(ctx, actor, "fleet.controller_removed", details)
	m.o.Log.Info("fleet: controller removed; this instance is no longer managed", "controller", mem.ControllerName)
	return conns, nil
}

// ServeController serves one controller connection until it ends: HTTP channels go to the REST handler and
// the internal fleet paths, a notice channel carries the health reports.
func (m *Member) ServeController(conn *transport.Conn) {
	m.mu.Lock()
	if m.mem == nil || m.baseCtx.Err() != nil {
		m.mu.Unlock()
		return
	}
	m.ctrlConns[conn] = struct{}{}
	m.ctrlSeen = m.o.Now()
	m.setProbesRunningLocked()
	name := m.mem.ControllerName
	m.mu.Unlock()
	m.o.Log.Info("fleet: controller connected", "controller", name)
	defer func() {
		m.mu.Lock()
		delete(m.ctrlConns, conn)
		m.ctrlSeen = m.o.Now()
		m.setProbesRunningLocked()
		m.mu.Unlock()
		m.o.Log.Info("fleet: controller disconnected", "controller", name)
	}()

	ctx, cancel := context.WithCancel(m.baseCtx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	l := transport.NewChannelListener()
	hs := &http.Server{
		Handler:           ControllerHandler(http.HandlerFunc(m.serveAPI), m.mux, m.resolve, m.o.WithPrincipal),
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          slog.NewLogLogger(m.o.Log.Handler(), slog.LevelDebug),
	}
	served := make(chan struct{})
	go func() { _ = hs.Serve(l); close(served) }()
	var hwg sync.WaitGroup
	hwg.Add(1)
	go func() {
		defer hwg.Done()
		m.sendHealth(ctx, conn)
	}()

	for nc := range conn.Channels() {
		if nc.ChannelType() != transport.ChanHTTP {
			_ = nc.Reject(ssh.Prohibited, "channel type not allowed")
			continue
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(reqs)
		if !l.Push(transport.ChannelConn(ch)) {
			_ = ch.Close()
		}
	}
	cancel()
	_ = hs.Close()
	<-served
	hwg.Wait()
}

func (m *Member) serveAPI(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	h := m.api
	m.mu.Unlock()
	if h == nil {
		writeProblem(w, http.StatusServiceUnavailable, "fleet_not_ready", "The instance is still starting.", "Try again in a moment.")
		return
	}
	h.ServeHTTP(w, r)
}

func (m *Member) resolve(r *http.Request, actor string, scopes []authz.Scope) (authz.Principal, error) {
	m.mu.Lock()
	mem := m.mem
	m.mu.Unlock()
	if mem == nil {
		return authz.Principal{}, ErrNotManaged
	}
	return EffectivePrincipal(r.Context(), m.o.Tokens, *mem, actor, scopes)
}

func (m *Member) health(ctx context.Context) Health {
	var h Health
	if m.o.Health != nil {
		h = m.o.Health(ctx)
	}
	if h.Version == "" {
		h.Version = m.o.Version
	}
	h.ControllerAddr = ControllerAddr(ctx, m.o.Repo)
	if mem, ok := m.Membership(); ok {
		h.Preset = mem.Preset
	}
	return h
}

// sendHealth opens the notice channel, sends one health report at once (the controller waits for it to
// learn the version) and then one every HealthEvery and on every change, a changed line for every batch of
// MemberOptions.Notices and the host sweep reports every SweepEvery. A failed write closes the connection, so the
// controller reconnects.
func (m *Member) sendHealth(ctx context.Context, conn *transport.Conn) {
	octx, cancel := context.WithTimeout(ctx, noticeOpenTimeout)
	nc, err := conn.Open(octx, transport.ChanNotice)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			m.o.Log.Warn("fleet: cannot open the notice channel to the controller", "error", err)
			_ = conn.Close()
		}
		return
	}
	defer nc.Close()
	write := func(n Notice) error {
		b, err := json.Marshal(n)
		if err != nil {
			return err
		}
		_ = nc.SetWriteDeadline(time.Now().Add(noticeWriteTimeout))
		_, err = nc.Write(append(b, '\n'))
		_ = nc.SetWriteDeadline(time.Time{})
		return err
	}
	send := func(h Health) error { return write(Notice{Type: NoticeHealth, Health: &h}) }
	var notices <-chan struct{}
	if m.o.Notices != nil {
		notices = m.o.Notices.C()
	}
	var results <-chan []uptime.RemoteResult
	if m.o.Probes != nil {
		results = m.o.Probes.Results()
	}
	var sweep <-chan time.Time
	if m.o.Sweep != nil {
		st := time.NewTicker(m.o.SweepEvery)
		defer st.Stop()
		sweep = st.C
	}
	last := m.health(ctx)
	if err := send(last); err != nil {
		_ = conn.Close()
		return
	}
	lastSent := time.Now()
	t := time.NewTicker(m.o.HealthPoll)
	defer t.Stop()
	for {
		force := false
		select {
		case <-ctx.Done():
			return
		case <-conn.Done():
			return
		case <-notices:
			ops := m.o.Notices.Take()
			if len(ops) == 0 {
				continue
			}
			if err := write(Notice{Type: NoticeChanged, Operations: ops}); err != nil {
				if ctx.Err() == nil {
					m.o.Log.Warn("fleet: change notice to the controller failed", "error", err)
					_ = conn.Close()
				}
				return
			}
			continue
		case <-m.reportC:
			rs := m.takeReports()
			parts := splitReports(rs)
			for i, part := range parts {
				if err := write(Notice{Type: NoticeBlocks, Blocks: part}); err != nil {
					m.requeueReports(slices.Concat(parts[i:]...))
					if ctx.Err() == nil {
						m.o.Log.Warn("fleet: blocks to the controller failed", "error", err)
						_ = conn.Close()
					}
					return
				}
			}
			continue
		case <-sweep:
			if err := m.sendSweep(write); err != nil {
				if ctx.Err() == nil {
					m.o.Log.Warn("fleet: host sweep reports to the controller failed", "error", err)
					_ = conn.Close()
				}
				return
			}
			continue
		case rs := <-results:
			for _, part := range splitResults(stampAge(rs, m.o.Now())) {
				if err := write(Notice{Type: NoticeProbeResults, Results: part}); err != nil {
					if ctx.Err() == nil {
						m.o.Log.Warn("fleet: check results to the controller failed", "error", err)
						_ = conn.Close()
					}
					return
				}
			}
			continue
		case <-m.healthNow:
			force = true
		case <-t.C:
		}
		h := m.health(ctx)
		if !force && h.Equal(last) && time.Since(lastSent) < m.o.HealthEvery {
			continue
		}
		if err := send(h); err != nil {
			if ctx.Err() == nil {
				m.o.Log.Warn("fleet: health report to the controller failed", "error", err)
				_ = conn.Close()
			}
			return
		}
		last, lastSent = h, time.Now()
	}
}

func validPeers(peers []Peer) error {
	if len(peers) > maxPeers {
		return fmt.Errorf("at most %d peers", maxPeers)
	}
	ids, keys := map[string]bool{}, map[string]bool{}
	for _, p := range peers {
		if p.ID == "" || len(p.ID) > maxPeerField || ids[p.ID] {
			return errors.New("every peer needs a unique id")
		}
		ids[p.ID] = true
		if len(p.Name) > maxPeerField*2 || len(p.URL) > 2048 {
			return errors.New("peer name or url too long")
		}
		u, err := url.Parse(p.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("peer url must be https")
		}
		if !strings.HasPrefix(p.HostKey, "SHA256:") || len(p.HostKey) > maxPeerField || keys[p.HostKey] {
			return errors.New("every peer needs a unique SHA256 host_key fingerprint")
		}
		keys[p.HostKey] = true
	}
	return nil
}

// putPeers stores the peer list the controller pushes (PUT /fleet/peers).
func (m *Member) putPeers(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPeersBody))
	var peers []Peer
	if err == nil {
		err = json.Unmarshal(body, &peers)
	}
	if err == nil {
		err = validPeers(peers)
	}
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "invalid_input", "Invalid peer list: "+cut(err.Error(), 200), "")
		return
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	managed := m.mem != nil
	m.mu.Unlock()
	if !managed {
		writeProblem(w, http.StatusConflict, "fleet_not_managed", "This instance is not managed.", "")
		return
	}
	if err := m.o.Repo.PutJSON(r.Context(), peersKey, peers); err != nil {
		m.o.Log.Error("fleet: store peers", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
		return
	}
	m.mu.Lock()
	m.setPeersLocked(peers)
	var stale []*transport.Conn
	for c, info := range m.peerConns {
		if m.peerByFP[info.fp] != info.id {
			stale = append(stale, c)
		}
	}
	m.mu.Unlock()
	for _, c := range stale {
		_ = c.Close()
	}
	m.signal()
	w.WriteHeader(http.StatusNoContent)
}

// leave is POST /fleet/leave: the controller removes this instance. The answer is sent before the
// connections close.
func (m *Member) leave(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	var actor authz.Principal
	if m.mem != nil {
		actor = authz.Principal{Kind: authz.PrincipalFleet, TokenID: m.mem.TokenID, Label: m.mem.ControllerName}
	}
	m.mu.Unlock()
	conns, err := m.removeController(WithAuditIP(r.Context(), "fleet"), actor)
	if err != nil {
		for _, c := range conns {
			_ = c.Close()
		}
	}
	switch {
	case errors.Is(err, ErrNotManaged):
		writeProblem(w, http.StatusConflict, "fleet_not_managed", "This instance is not managed.", "")
		return
	case err != nil:
		m.o.Log.Error("fleet: leave", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
	_ = http.NewResponseController(w).Flush()
	time.AfterFunc(leaveCloseDelay, func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
}

// Run keeps the peer connections, runs the alert decision every DecideEvery and closes every fleet
// connection when ctx ends. It returns after its goroutines stopped.
func (m *Member) Run(ctx context.Context) {
	if err := m.Load(ctx); err != nil && ctx.Err() == nil {
		m.o.Log.Error("fleet: load membership", "error", err)
	}
	m.mu.Lock()
	m.start = m.o.Now()
	m.mu.Unlock()

	dialers := map[string]*peerDialer{}
	var addrs []string // the peer addresses OnPeerAddrs got last
	t := time.NewTicker(m.o.DecideEvery)
	for done := false; !done; {
		select {
		case <-ctx.Done():
			done = true
		case <-m.addrC:
			m.publishPeerAddrs(&addrs)
		case <-m.changed:
			m.syncDialers(ctx, dialers)
		case <-t.C:
			m.decideTick(ctx)
		}
	}
	t.Stop()
	for _, d := range dialers {
		d.cancel()
	}
	for _, d := range dialers {
		<-d.done
	}
	m.baseStop()
	m.mu.Lock()
	conns := make([]*transport.Conn, 0, len(m.ctrlConns)+len(m.peerConns))
	for c := range m.ctrlConns {
		conns = append(conns, c)
	}
	for c := range m.peerConns {
		conns = append(conns, c)
	}
	m.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// selfSeenLocked is the last contact with the controller: now while connected, zero for never.
func (m *Member) selfSeenLocked(now time.Time) time.Time {
	if len(m.ctrlConns) > 0 {
		return now
	}
	return m.ctrlSeen
}

// decideTick runs Decide once and publishes or resolves the fleet alerts. It never publishes after ctx ended
// (own shutdown).
func (m *Member) decideTick(ctx context.Context) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	now := m.o.Now()
	m.mu.Lock()
	if m.mem == nil {
		m.mu.Unlock()
		return
	}
	selfPrio := m.selfPrio
	if m.selfID == "" && len(m.peerByFP) > 0 {
		selfPrio = math.MaxInt // not in the pushed list: never take the duty from a listed peer
	}
	selfSeen := m.selfSeenLocked(now)
	if selfSeen.Before(m.start) {
		selfSeen = m.start
	}
	v := View{
		Now: now, Delay: m.delay, SelfID: m.selfID, SelfPriority: selfPrio, SelfSeen: selfSeen,
		Peers: make(map[string]PeerState, len(m.heard)), PeerPriority: map[string]int{}, AliveWindow: m.o.AliveWindow,
	}
	names := map[string]string{}
	for _, p := range m.peers {
		if p.HostKey == m.selfFP {
			continue
		}
		v.PeerPriority[p.ID] = p.Priority
		names[p.ID] = p.Name
	}
	for id, st := range m.heard {
		v.Peers[id] = st
	}
	d := Decide(v)
	prevCut := m.last.OnlySelfCut
	m.last = d
	ctrlName := m.mem.ControllerName

	wantOffline := d.ControllerOffline && d.Duty
	publishCtrl := wantOffline && !m.pubOffline
	resolveCtrl := !wantOffline && m.pubOffline
	m.pubOffline = wantOffline
	want := map[string]bool{}
	for _, id := range d.OfflinePeers {
		want[id] = true
	}
	var publishPeers, resolvePeers []string
	for id := range want {
		if !m.pubPeers[id] {
			publishPeers = append(publishPeers, id)
		}
	}
	for id := range m.pubPeers {
		if !want[id] {
			resolvePeers = append(resolvePeers, id)
		}
	}
	m.pubPeers = want
	start := m.start
	m.mu.Unlock()
	sort.Strings(publishPeers)

	if d.OnlySelfCut != prevCut {
		if d.OnlySelfCut {
			m.o.Log.Warn("fleet: controller unreachable from here only; a peer still sees it", "controller", ctrlName)
		} else {
			m.o.Log.Info("fleet: controller reachable again or offline for every peer", "controller", ctrlName)
		}
	}
	if publishCtrl {
		m.o.Events.Publish(events.Event{
			Type: events.FleetControllerOffline, Key: "controller",
			Title: "Controller offline: " + ctrlName,
			Message: fmt.Sprintf("%s has not connected since %s. The server or its internet connection is down.",
				ctrlName, d.LastSeen.In(time.Local).Format("15:04")),
			Fields: map[string]string{"controller": ctrlName, "since": d.LastSeen.UTC().Format(time.RFC3339)},
			Path:   "/fleet",
		})
	}
	if resolveCtrl {
		m.o.Events.Resolve(events.FleetControllerOffline, "controller")
	}
	for _, id := range publishPeers {
		since := v.Peers[id].LastHeard
		if since.IsZero() {
			since = start
		}
		m.o.Events.Publish(events.Event{
			Type: events.FleetPeerOffline, Key: id,
			Title: "Instance offline: " + names[id],
			Message: fmt.Sprintf("%s has not been reachable since %s. The controller is offline too, so this instance reports it.",
				names[id], since.In(time.Local).Format("15:04")),
			Fields: map[string]string{"instance": names[id], "since": since.UTC().Format(time.RFC3339)},
			Path:   "/fleet",
		})
	}
	for _, id := range resolvePeers {
		m.o.Events.Resolve(events.FleetPeerOffline, id)
	}
}

// MemberStatus is the live state of the managed-instance side, for the Fleet page.
type MemberStatus struct {
	Managed           bool
	ControllerName    string
	Connected         bool
	ControllerSeen    time.Time // zero = not since start
	ControllerOffline bool
	Duty              bool
	OnlySelfCut       bool
	Peers             []PeerStatus
}

// PeerStatus is one peer as this instance sees it.
type PeerStatus struct {
	Peer
	Alive     bool
	LastHeard time.Time
}

// Status returns the live state.
func (m *Member) Status() MemberStatus {
	now := m.o.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := MemberStatus{
		Managed: m.mem != nil, Connected: len(m.ctrlConns) > 0, ControllerSeen: m.selfSeenLocked(now),
		ControllerOffline: m.last.ControllerOffline, Duty: m.last.Duty, OnlySelfCut: m.last.OnlySelfCut,
	}
	if m.mem != nil {
		st.ControllerName = m.mem.ControllerName
	}
	for _, p := range m.peers {
		if p.HostKey == m.selfFP {
			continue
		}
		h := m.heard[p.ID]
		st.Peers = append(st.Peers, PeerStatus{
			Peer: p, LastHeard: h.LastHeard,
			Alive: !h.LastHeard.IsZero() && now.Sub(h.LastHeard) < m.o.AliveWindow,
		})
	}
	return st
}

// ValidPreset reports whether preset can be the grants of a fleet token: a known preset without placeholder
// resources (deploy-site and deploy-app need one site or app, a controller token has none).
func ValidPreset(preset string) error {
	_, err := presetGrants(preset)
	return err
}

// Membership returns the stored membership of this managed instance.
func (m *Member) Membership() (Membership, bool) {
	m.ensureLoaded()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mem == nil {
		return Membership{}, false
	}
	return *m.mem, true
}

// SetPreset replaces the grants of the controller: it creates a new fleet token with the preset, stores it
// in the membership and revokes the old one. Requests in flight keep the old token until they end.
func (m *Member) SetPreset(ctx context.Context, actor authz.Principal, preset string) error {
	grants, err := presetGrants(preset)
	if err != nil {
		return err
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.ensureLoaded()
	m.mu.Lock()
	if m.mem == nil {
		m.mu.Unlock()
		return ErrNotManaged
	}
	mem := *m.mem
	m.mu.Unlock()
	if mem.Preset == preset {
		return nil
	}
	createdBy := ""
	if m.o.AdminUserID != nil {
		if createdBy, err = m.o.AdminUserID(ctx); err != nil {
			return err
		}
	}
	tok, err := m.o.Tokens.CreateFleet(ctx, "Fleet controller "+mem.ControllerName, createdBy, grants)
	if err != nil {
		return err
	}
	old, oldPreset := mem.TokenID, mem.Preset
	mem.TokenID, mem.Preset = tok.ID, preset
	if err := m.o.Repo.PutJSON(ctx, membershipKey, mem); err != nil {
		_ = m.o.Tokens.RevokeFleet(context.WithoutCancel(ctx), tok.ID)
		return err
	}
	m.mu.Lock()
	m.setMembershipLocked(&mem)
	m.mu.Unlock()
	select { // the controller learns the new preset at once
	case m.healthNow <- struct{}{}:
	default:
	}
	if old != "" {
		if err := m.o.Tokens.RevokeFleet(context.WithoutCancel(ctx), old); err != nil {
			m.o.Log.Error("fleet: revoke the old fleet token", "error", err)
		}
	}
	if m.o.Shares != nil {
		m.o.Shares.recheckProbes(ctx) // the new rights may not include uptime:write
		m.o.Shares.recheckAllow(ctx)  // nor settings:write (a preset with it gets the list at the next reconcile)
		m.o.Shares.recheckRules(ctx)  // the blocking rules need settings:write too
		m.o.Shares.recheckBlocks(ctx) // the fleet blocks need scanner:write
	}
	m.audit(ctx, actor, "fleet.controller_rights_updated", map[string]any{"controller": mem.ControllerName, "from": oldPreset, "preset": preset})
	return nil
}
