package fleet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnscheck"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/transport"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

// Instance states in InstanceStatus.State.
const (
	StateOnline          = "online"
	StateOffline         = "offline"
	StateConnecting      = "connecting"
	StateVersionMismatch = "version_mismatch"
)

// Health checks that raise fleet.instance_unhealthy (key "<instance id>:<check>").
const (
	CheckNginxDown    = "nginx_down"
	CheckReloadFailed = "reload_failed"
	CheckDiskLow      = "disk_low"
)

const (
	DefaultOfflineDelay = 3 * time.Minute
	ownOutageWindow     = time.Minute
	defaultBackoffMin   = time.Second
	defaultBackoffMax   = time.Minute
	defaultTouchEvery   = time.Minute
	defaultResyncEvery  = 10 * time.Minute
	defaultTickEvery    = 5 * time.Second
	defaultHelloTimeout = 15 * time.Second
	defaultStableAfter  = 30 * time.Second
	dialTimeout         = 30 * time.Second
	pairTimeout         = 15 * time.Second
	pushTimeout         = 15 * time.Second
	pushRetryMin        = 5 * time.Second // a failed peers push is retried, doubling up to pushRetryMax
	pushRetryMax        = 2 * time.Minute
	leaveTimeout        = 10 * time.Second
	diskLowBytes        = 1 << 30
	maxNoticeLine       = 64 << 10
	maxPairAnswer       = 16 << 10
	maxInstanceName     = 100
)

var (
	// ErrHostKeyMismatch: the instance's host key does not match the fingerprint of the connection text.
	ErrHostKeyMismatch = transport.ErrHostKeyMismatch
	// ErrUnreachable: the pairing request did not reach a working npme fleet socket.
	ErrUnreachable = errors.New("fleet: instance unreachable")
	// ErrAlreadyManaged: the instance is already in this fleet, managed by another controller or a controller itself.
	ErrAlreadyManaged  = errors.New("fleet: instance already managed")
	ErrNameInvalid     = errors.New("fleet: instance name must be 1-100 characters without control characters")
	ErrNameTaken       = errors.New("fleet: instance name in use")
	ErrPriorityInvalid = errors.New("fleet: priority must be at least 1")
	// ErrInstanceOffline: Do was called for an instance that is not connected.
	ErrInstanceOffline = errors.New("fleet: instance offline")
	// ErrNotFound: no instance with this id.
	ErrNotFound = fleetstore.ErrNotFound
)

// ControllerOptions configures a Controller. Zero timings use the defaults.
type ControllerOptions struct {
	Repo     *fleetstore.Repo
	Identity ssh.Signer
	Events   events.Publisher
	Audit    *audit.Logger
	Now      func() time.Time
	Log      *slog.Logger
	Version  string
	// Name returns this controller's display name (sent at pairing).
	Name   func(ctx context.Context) string
	Shares ShareSource // may be nil: nothing is shared
	// Cache keeps the lists of every instance (nil = no cache). Run loads it first; the lists are refreshed after
	// every connect, on changed notices and every TouchEvery.
	Cache *Cache
	// HTTPClient is used for pairing and the WebSocket dial; nil = TLS verified, env proxies.
	HTTPClient *http.Client
	// Probes takes the results of the checks the instances run for this controller's monitors (the uptime service);
	// nil = results are dropped.
	Probes ProbeSink
	// StatusEntries holds the remote entries of this controller's status pages; with it the controller runs the status
	// feed (statusfeed.go). nil = no feed.
	StatusEntries *StatusEntries
	// StatusUptime is the controller's uptime service for the feed: its monitor list and public snapshots. nil = its
	// monitors cannot be listed on other instances' pages.
	StatusUptime StatusUptime
	// HostWatch resolves the host names of the instance URLs (owner fleet.urls) for the automatic fleet addresses; nil =
	// only IP literals and the peer addresses count.
	HostWatch *hostwatch.Watcher
	// OnAutoAddrs gets the automatic fleet addresses after every change (nil after the fleet reset); the server sets
	// scanner.SetFleetAuto. nil = none.
	OnAutoAddrs func(addrs []string)
	// OnSelfAddr gets this controller's own public address as its instances see it (MajorityAddr of
	// ControllerAddresses) whenever it changes; the server sets AutoSet.SetSelf, so the address is never blocked and
	// counts as own traffic here, like on every instance. The address is stored (kv fleet.self_addr) and handed over at
	// Run; it changes only when a new majority is reached, and goes ("") when a removal leaves no majority and at the
	// fleet reset. nil = none.
	OnSelfAddr func(addr string)
	// Sweep counts the host sweep reports of the instances together (the scanner's union tracker); SweepSelf gives
	// this controller's own reports, fed in every SweepEvery (default 5 s) while the role is controller. nil = the
	// host_sweep notices are dropped (and no own reports are fed).
	Sweep      SweepSink
	SweepSelf  SweepSource
	SweepEvery time.Duration

	OfflineDelay time.Duration // before fleet.instance_offline; default 3 min
	BackoffMin   time.Duration // first reconnect delay; default 1 s
	BackoffMax   time.Duration // default 60 s
	TouchEvery   time.Duration // last_seen_at update while online; default 60 s
	TickEvery    time.Duration // outage evaluation; default 5 s
	HelloTimeout time.Duration // wait for the first health report after connect; default 15 s
	StableAfter  time.Duration // a connection up this long resets the reconnect backoff; default 30 s
	ResyncEvery  time.Duration // peers push + reconcile again on a connected instance; default 10 min
	// StatusEvery is the period of the status feed; default 60 s. StatusDebounce is the wait after a change; default 2 s.
	StatusEvery, StatusDebounce time.Duration
}

// InstanceStatus is the live state of one instance.
type InstanceStatus struct {
	fleetstore.Instance
	State  string // online|offline|connecting|version_mismatch
	Since  time.Time
	RTT    time.Duration
	Health *Health
	// Skipped lists the shared objects the instance could not take at the last reconcile (text).
	Skipped []string
	// ProbeSkips names, per monitor ID, why the instance does not run a check it was sent (last reconcile).
	ProbeSkips map[string]string
	// Addrs are the instance's public addresses: the peer address of the last dial and the addresses of its URL host.
	Addrs PublicAddrs
}

// Controller keeps one connection per paired instance, tracks online/offline, reads health reports and
// raises the fleet outage events.
type Controller struct {
	o          ControllerOptions
	pairClient *http.Client

	mu      sync.Mutex
	running bool
	runCtx  context.Context
	workers map[string]*worker
	delay   time.Duration
	// shareTimer is the pending debounced reconcile of SharesChanged
	shareTimer *time.Timer
	// statusTimer is the pending debounced status feed run; statusRunning: a run is going on, statusAgain: one more
	// run follows it
	statusTimer                *time.Timer
	statusRunning, statusAgain bool
	wg                         sync.WaitGroup // workers and background pushes; Add only under mu while running

	probeDrops  atomic.Int64 // result batches dropped since the last warning
	probeDropAt atomic.Int64 // unix ms of the last warning

	// autoMu serializes refreshAuto; autoList is the automatic address list handed out last (guarded by autoMu).
	// savedAddrs are the instances' addresses of kv fleet.auto_addrs read at Run (guarded by mu).
	// selfAddr is the address handed to OnSelfAddr last (guarded by autoMu).
	autoMu     sync.Mutex
	autoList   []string
	selfAddr   string
	savedAddrs map[string]PublicAddrs

	blocks atomic.Pointer[blockSink] // the handler of blocks notices (fleet blocks, set by NewService)
	live   atomic.Pointer[liveCache] // the live cache (set by NewService): changes invalidate, removals drop

	// sweepQ holds the host_sweep notice lines for runSweep; sweepDropAt is the unix ms of the last drop warning.
	sweepQ      chan sweepBatch
	sweepDropAt atomic.Int64
}

type worker struct {
	cancel  context.CancelFunc
	done    chan struct{}
	kick    chan struct{}
	shareMu sync.Mutex // one reconcile at a time

	// guarded by Controller.mu
	inst        fleetstore.Instance
	state       string
	since       time.Time
	conn        *transport.Conn
	push        *peerPush // of the current connection
	rt          *http.Transport
	compatible  bool
	health      *Health
	problems    map[string]string // check → detail
	skipped     []string          // of the last reconcile
	copies      []CopyState       // the instance's copies at the last reconcile
	copiesKnown bool              // copies holds a reported state
	heldBlocks  []heldBlocks      // blocks notices received while copiesKnown was false (takeBlocks, Reconcile)
	probeSkips  map[string]string // monitor ID → why the instance does not run the check (last reconcile)
	syncedAt    time.Time         // start of the last after-connect sync
	syncFailed  bool              // the last sync failed (reconcile error or first peers push)
	addrs       PublicAddrs       // public addresses (automatic fleet addresses, Fleet page)
}

// NewController returns a Controller; Run starts it.
func NewController(o ControllerOptions) *Controller {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Events == nil {
		o.Events = events.Nop{}
	}
	if o.Name == nil {
		o.Name = func(context.Context) string { return "npme" }
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&o.OfflineDelay, DefaultOfflineDelay)
	def(&o.BackoffMin, defaultBackoffMin)
	def(&o.BackoffMax, defaultBackoffMax)
	def(&o.TouchEvery, defaultTouchEvery)
	def(&o.TickEvery, defaultTickEvery)
	def(&o.HelloTimeout, defaultHelloTimeout)
	def(&o.StableAfter, defaultStableAfter)
	def(&o.ResyncEvery, defaultResyncEvery)
	def(&o.StatusEvery, defaultStatusEvery)
	def(&o.StatusDebounce, defaultStatusDebounce)
	def(&o.SweepEvery, defaultSweepEvery)

	pc := &http.Client{}
	if o.HTTPClient != nil {
		cp := *o.HTTPClient
		pc = &cp
	}
	pc.Timeout = pairTimeout
	pc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c := &Controller{o: o, pairClient: pc, workers: map[string]*worker{}, delay: o.OfflineDelay, sweepQ: make(chan sweepBatch, sweepQueueSize)}
	if o.HostWatch != nil {
		o.HostWatch.OnChange(c.refreshAuto)
	}
	return c
}

// SetOfflineDelay changes the delay before fleet.instance_offline.
func (c *Controller) SetOfflineDelay(d time.Duration) {
	if d <= 0 {
		d = DefaultOfflineDelay
	}
	c.mu.Lock()
	c.delay = d
	c.mu.Unlock()
}

type auditIPKey struct{}

// WithAuditIP sets the client address that Add, Remove and Update write into the audit log (default "local").
func WithAuditIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, auditIPKey{}, ip)
}

func auditIP(ctx context.Context) string {
	if ip, ok := ctx.Value(auditIPKey{}).(string); ok && ip != "" {
		return ip
	}
	return "local"
}

func (c *Controller) audit(ctx context.Context, actor authz.Principal, action, id string, details map[string]any) {
	if c.o.Audit == nil {
		return
	}
	if err := c.o.Audit.Record(ctx, actor, auditIP(ctx), action, "fleet_instance", id, details); err != nil {
		c.o.Log.Error("fleet: audit", "action", action, "error", err)
	}
}

// Run starts a connection loop for every stored instance and evaluates outages until ctx ends. It returns
// after every goroutine it started has stopped.
func (c *Controller) Run(ctx context.Context) {
	if c.o.Cache != nil {
		if err := c.o.Cache.Load(ctx); err != nil {
			c.o.Log.Error("fleet: load the cached lists", "error", err)
		}
	}
	var saved autoDoc
	if _, err := c.o.Repo.GetJSON(ctx, autoAddrsKey, &saved); err != nil {
		c.o.Log.Error("fleet: read the automatic fleet addresses", "error", err)
	}
	var self struct {
		Addr string `json:"addr"`
	}
	if _, err := c.o.Repo.GetJSON(ctx, selfAddrKey, &self); err != nil {
		c.o.Log.Error("fleet: read the controller's own address", "error", err)
	}
	c.autoMu.Lock()
	c.autoList = saved.Addrs
	if c.o.OnSelfAddr != nil && self.Addr != "" && self.Addr != c.selfAddr {
		c.selfAddr = self.Addr
		c.o.OnSelfAddr(self.Addr)
	}
	c.autoMu.Unlock()
	c.mu.Lock()
	c.running, c.runCtx = true, ctx
	c.savedAddrs = saved.Instances
	c.mu.Unlock()

	list, err := c.o.Repo.ListInstances(ctx)
	if err != nil {
		c.o.Log.Error("fleet: list instances", "error", err)
	}
	c.mu.Lock()
	for _, inst := range list {
		c.startLocked(inst)
	}
	c.mu.Unlock()
	c.refreshAuto()

	sweepDone := make(chan struct{})
	go func() { defer close(sweepDone); c.runSweep(ctx) }()

	tracker := &outageTracker{window: ownOutageWindow}
	t := time.NewTicker(c.o.TickEvery)
	feed := time.NewTicker(c.o.StatusEvery)
	for done := false; !done; {
		select {
		case <-ctx.Done():
			done = true
		case <-t.C:
			c.tick(ctx, tracker)
		case <-feed.C:
			c.mu.Lock()
			c.startStatusLocked()
			c.mu.Unlock()
		}
	}
	t.Stop()
	feed.Stop()
	<-sweepDone
	c.mu.Lock()
	c.running = false
	c.mu.Unlock()
	c.wg.Wait()
	if c.o.Cache != nil {
		c.o.Cache.stop()
	}
}

// refreshLists starts a refresh of the instance's cached lists (nil ops = all) without waiting for it.
func (c *Controller) refreshLists(id string, ops []string) {
	if c.o.Cache == nil {
		return
	}
	if ops == nil {
		ops = cachedOpIDs()
	}
	c.o.Cache.refreshAsync(id, ops)
}

func (c *Controller) startLocked(inst fleetstore.Instance) {
	if !c.running {
		return
	}
	if _, ok := c.workers[inst.ID]; ok {
		return
	}
	wctx, cancel := context.WithCancel(c.runCtx)
	w := &worker{
		cancel: cancel, done: make(chan struct{}), kick: make(chan struct{}, 1),
		inst: inst, state: StateConnecting, since: c.o.Now(), addrs: clonePublic(c.savedAddrs[inst.ID]),
	}
	c.workers[inst.ID] = w
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer close(w.done)
		c.loop(wctx, w)
	}()
}

func (c *Controller) instance(w *worker) fleetstore.Instance {
	c.mu.Lock()
	defer c.mu.Unlock()
	return w.inst
}

// loop dials the instance with backoff until ctx ends. The backoff is reset only after a connection stayed up
// for StableAfter (or on a Reconnect), so an instance that accepts and drops at once is not redialed in a
// tight loop.
func (c *Controller) loop(ctx context.Context, w *worker) {
	var backoff time.Duration
	for ctx.Err() == nil {
		inst := c.instance(w)
		dctx, cancel := context.WithTimeout(ctx, dialTimeout)
		var peer atomic.Pointer[string] // the address the dial reached (automatic fleet addresses)
		dctx = httptrace.WithClientTrace(dctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				if a := peerAddr(info.Conn.RemoteAddr()); a != "" {
					peer.Store(&a)
				}
			}
		}})
		conn, err := transport.Dial(dctx, dialURL(inst.URL), c.o.Identity, inst.HostKey, c.o.HTTPClient)
		cancel()
		if err == nil {
			if viaProxy(c.o.HTTPClient, inst.URL) {
				// the peer is the proxy (HTTP(S)_PROXY), never an instance address; a stale peer goes
				if c.peerOf(w) != "" {
					c.setPeer(w, "")
				}
			} else if p := peer.Load(); p != nil {
				c.setPeer(w, *p)
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.dialFailed(w, inst, err)
			if !c.backoffWait(ctx, w, &backoff) {
				return
			}
			continue
		}
		select { // a reconnect asked for during the dial is done
		case <-w.kick:
		default:
		}
		up := time.Now()
		if kicked := c.serve(ctx, w, conn); kicked || time.Since(up) >= c.o.StableAfter {
			backoff = 0
			continue
		}
		if !c.backoffWait(ctx, w, &backoff) {
			return
		}
	}
}

// backoffWait grows the backoff (BackoffMin doubling up to BackoffMax, plus up to 20 % jitter) and waits for it.
// A Reconnect ends the wait and resets the backoff. It returns false when ctx ended.
func (c *Controller) backoffWait(ctx context.Context, w *worker, backoff *time.Duration) bool {
	if *backoff == 0 {
		*backoff = c.o.BackoffMin
	} else {
		*backoff = min(*backoff*2, c.o.BackoffMax)
	}
	t := time.NewTimer(*backoff + time.Duration(rand.Int64N(int64(*backoff)/5+1)))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-w.kick:
		*backoff = 0
	case <-t.C:
	}
	return true
}

func (c *Controller) dialFailed(w *worker, inst fleetstore.Instance, err error) {
	c.mu.Lock()
	first := w.state != StateOffline
	w.state = StateOffline
	c.mu.Unlock()
	if first {
		c.o.Log.Warn("fleet: cannot connect to instance", "instance", inst.Name, "error", err)
	} else {
		c.o.Log.Debug("fleet: cannot connect to instance", "instance", inst.Name, "error", err)
	}
}

// serve runs one connection until it ends, ctx ends or a reconnect is requested (then it returns true).
func (c *Controller) serve(ctx context.Context, w *worker, conn *transport.Conn) (kicked bool) {
	cctx, ccancel := context.WithCancel(ctx)
	var cwg sync.WaitGroup
	healthCh := make(chan Health)
	probeCh := make(chan []uptime.RemoteResult, probeQueue)
	id := c.instance(w).ID
	cwg.Add(1)
	go func() {
		defer cwg.Done()
		c.acceptNotices(cctx, conn, id, healthCh, probeCh, &cwg)
	}()
	if c.o.Probes != nil {
		cwg.Go(func() { c.reportProbes(cctx, id, probeCh) })
	}
	rt := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return conn.Open(ctx, transport.ChanHTTP)
		},
		DisableKeepAlives: true,
	}
	push := &peerPush{ctx: cctx}
	c.mu.Lock()
	w.conn, w.rt, w.push, w.state = conn, rt, push, StateConnecting
	name := w.inst.Name
	c.mu.Unlock()
	c.o.Log.Info("fleet: instance connected", "instance", name)

	defer func() {
		downAt := c.o.Now()
		ccancel()
		_ = conn.Close()
		cwg.Wait()
		rt.CloseIdleConnections()
		c.mu.Lock()
		w.conn, w.rt, w.push, w.compatible = nil, nil, nil, false
		w.state, w.since = StateOffline, downAt
		name := w.inst.Name
		c.mu.Unlock()
		c.probesGone(id) // after the last reported batch (cwg) and with the state offline
		c.o.Log.Info("fleet: instance disconnected", "instance", name)
	}()

	// The instance sends a health report (with its version) right after it connects.
	var first *Health
	hello := time.NewTimer(c.o.HelloTimeout)
	select {
	case h := <-healthCh:
		first = &h
	case <-hello.C:
	case <-conn.Done():
		return
	case <-ctx.Done():
		hello.Stop()
		return
	case <-w.kick:
		hello.Stop()
		return true
	}
	hello.Stop()

	startSync := func() {
		cwg.Add(1)
		go func() {
			defer cwg.Done()
			c.afterConnect(cctx, w, id, push, &cwg)
		}()
	}
	version := c.instance(w).Version
	if first != nil && first.Version != "" {
		version = first.Version
	}
	if c.setVersion(ctx, w, version) {
		startSync()
	}
	if first != nil {
		c.applyHealth(w, *first)
	}
	// every list right after a connect; a version mismatch only blocks writes, its lists are read too
	c.refreshLists(id, nil)

	touch := time.NewTicker(c.o.TouchEvery)
	defer touch.Stop()
	for {
		select {
		case <-conn.Done():
			return
		case <-ctx.Done():
			return
		case <-w.kick:
			return true
		case <-touch.C:
			c.touch(ctx, w, version)
			if c.resyncDue(w) {
				startSync()
			}
			c.refreshLists(id, nil)
		case h := <-healthCh:
			c.applyHealth(w, h)
			if h.Version != "" && h.Version != version {
				version = h.Version
				if c.setVersion(ctx, w, version) {
					startSync()
				}
			}
		}
	}
}

// setVersion records the instance version and the state that follows from it. It reports whether the
// after-connect sync (peers push, reconcile) is due: the version is compatible and was not before (first
// report of this connection or an update that ended a version mismatch).
func (c *Controller) setVersion(ctx context.Context, w *worker, version string) bool {
	ok := versionCompatible(c.o.Version, version)
	now := c.o.Now()
	c.mu.Lock()
	due := ok && !w.compatible
	if w.state == StateConnecting {
		w.since = now
	}
	w.inst.Version = version
	w.compatible = ok
	if ok {
		w.state = StateOnline
	} else {
		w.state = StateVersionMismatch
	}
	name, id := w.inst.Name, w.inst.ID
	c.mu.Unlock()
	if !ok {
		c.o.Log.Warn("fleet: instance runs another npme version; no pushes until it is updated",
			"instance", name, "instance_version", version, "version", c.o.Version)
		c.probesGone(id)
	}
	c.touch(ctx, w, version)
	return due
}

// resyncDue reports whether the periodic re-sync is due: the instance is compatible and the last sync failed or is
// older than ResyncEvery. It marks the sync as started, so a slow one is not started twice.
func (c *Controller) resyncDue(w *worker) bool {
	now := c.o.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !w.compatible || (!w.syncFailed && now.Sub(w.syncedAt) < c.o.ResyncEvery) {
		return false
	}
	w.syncedAt = now
	return true
}

func (c *Controller) afterConnect(ctx context.Context, w *worker, id string, push *peerPush, wg *sync.WaitGroup) {
	c.mu.Lock()
	w.syncedAt = c.o.Now()
	c.mu.Unlock()
	failed := !c.pushPeers(push, w, id, wg)
	if err := c.Reconcile(ctx, id); err != nil && ctx.Err() == nil {
		failed = true
		c.o.Log.Warn("fleet: reconcile", "instance", c.instance(w).Name, "error", err)
	}
	if ctx.Err() == nil {
		c.mu.Lock()
		w.syncFailed = failed
		c.mu.Unlock()
		c.StatusChanged() // its status pages and its monitors are fed again
	}
}

// touch stores the last contact time and version of the instance.
func (c *Controller) touch(ctx context.Context, w *worker, version string) {
	now := c.o.Now()
	id := c.instance(w).ID
	if err := c.o.Repo.TouchInstance(ctx, id, now, version); err != nil {
		if !errors.Is(err, fleetstore.ErrNotFound) && ctx.Err() == nil {
			c.o.Log.Warn("fleet: store last contact", "error", err)
		}
		return
	}
	c.mu.Lock()
	w.inst.LastSeenAt, w.inst.Version = now.UTC().Truncate(time.Millisecond), version
	c.mu.Unlock()
}

// acceptNotices accepts the notice channels the instance opens, forwards their health reports and check results and
// starts a refresh of the lists a changed notice names (unknown operations are dropped). Check results go to probeCh
// without waiting (a full queue drops the batch: the uptime service is busy and newer results follow). Every other
// channel type is refused. It returns when the connection ends.
func (c *Controller) acceptNotices(ctx context.Context, conn *transport.Conn, id string, healthCh chan<- Health,
	probeCh chan<- []uptime.RemoteResult, wg *sync.WaitGroup) {
	for nc := range conn.Channels() {
		if nc.ChannelType() != transport.ChanNotice {
			_ = nc.Reject(ssh.Prohibited, "channel type not allowed")
			continue
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(reqs)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer ch.Close()
			sc := bufio.NewScanner(ch)
			sc.Buffer(make([]byte, 0, 4096), maxNoticeLine)
			for sc.Scan() {
				var n Notice
				if json.Unmarshal(sc.Bytes(), &n) != nil {
					continue
				}
				if n.Type == NoticeChanged && len(n.Operations) > 0 {
					c.refreshLists(id, n.Operations)
					if lc := c.live.Load(); lc != nil {
						lc.invalidate(id) // a change on the instance: its live answers are asked again
					}
					if statusOps(n.Operations) {
						c.StatusChanged()
					}
					continue
				}
				if n.Type == NoticeBlocks {
					c.takeBlocks(ctx, id, n.Blocks)
					continue
				}
				if n.Type == NoticeSweep {
					c.takeSweep(n.Sweep)
					continue
				}
				if n.Type == NoticeProbeResults && len(n.Results) > 0 {
					if c.o.Probes == nil {
						continue
					}
					receivedAt(n.Results, c.o.Now())
					select {
					case probeCh <- n.Results:
					default:
						c.probeDropped(id)
					}
					continue
				}
				if n.Type != NoticeHealth || n.Health == nil {
					continue
				}
				select {
				case healthCh <- *n.Health:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
}

// healthProblems returns the failing checks of h with their detail text.
func healthProblems(h Health) map[string]string {
	p := map[string]string{}
	if !h.NginxRunning {
		p[CheckNginxDown] = "nginx is not running."
	}
	if h.LastReloadError != "" {
		p[CheckReloadFailed] = "The last nginx reload failed: " + cut(h.LastReloadError, 300)
	}
	if h.DataFreeBytes < diskLowBytes {
		p[CheckDiskLow] = fmt.Sprintf("Only %d MiB free on the data disk.", h.DataFreeBytes>>20)
	}
	return p
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

var checkOrder = []string{CheckNginxDown, CheckReloadFailed, CheckDiskLow}

// applyHealth stores h and publishes or resolves fleet.instance_unhealthy per check.
func (c *Controller) applyHealth(w *worker, h Health) {
	next := healthProblems(h)
	c.mu.Lock()
	hh := h
	presetChanged := w.health != nil && w.health.Preset != h.Preset
	w.health = &hh
	prev := w.problems
	w.problems = next
	id, name := w.inst.ID, w.inst.Name
	c.mu.Unlock()
	c.refreshSelf(false)
	if lc := c.live.Load(); presetChanged && lc != nil {
		lc.forget(id) // answers made with the old rights are never served again
	}

	for _, check := range checkOrder {
		detail, bad := next[check]
		_, had := prev[check]
		switch {
		case bad && !had:
			c.o.Events.Publish(events.Event{
				Type: events.FleetInstanceUnhealthy, Key: id + ":" + check,
				Title:   "Instance problem: " + name,
				Message: name + ": " + detail,
				Fields:  map[string]string{"instance": name, "check": check, "detail": detail},
				Path:    "/fleet",
			})
		case !bad && had:
			c.o.Events.Resolve(events.FleetInstanceUnhealthy, id+":"+check)
		}
	}
}

// tick runs the outage tracker once.
func (c *Controller) tick(ctx context.Context, o *outageTracker) {
	now := c.o.Now()
	states := map[string]time.Time{}
	names := map[string]string{}
	c.mu.Lock()
	o.delay = c.delay
	for id, w := range c.workers {
		names[id] = w.inst.Name
		if w.conn == nil {
			states[id] = w.since
		}
	}
	total := len(c.workers)
	c.mu.Unlock()

	publish, resolve, own := o.Tick(now, states, total)
	for _, id := range publish {
		since := states[id]
		c.o.Events.Publish(events.Event{
			Type: events.FleetInstanceOffline, Key: id,
			Title: "Instance offline: " + names[id],
			Message: fmt.Sprintf("%s has not been connected since %s. The server, its internet connection or npme on it is down.",
				names[id], since.In(time.Local).Format("15:04")),
			Fields: map[string]string{"instance": names[id], "since": since.UTC().Format(time.RFC3339)},
			Path:   "/fleet",
		})
	}
	for _, id := range resolve {
		c.o.Events.Resolve(events.FleetInstanceOffline, id)
	}
	if own != nil && c.o.Audit != nil {
		system := authz.Principal{Kind: authz.PrincipalSystem, Label: "fleet"}
		if err := c.o.Audit.Record(ctx, system, "local", "fleet.controller_connection_lost", "fleet", "", map[string]any{
			"from": own[0].UTC().Format(time.RFC3339), "to": own[1].UTC().Format(time.RFC3339),
		}); err != nil {
			c.o.Log.Error("fleet: audit", "action", "fleet.controller_connection_lost", "error", err)
		}
		c.o.Log.Warn("fleet: the controller lost its own connection", "from", own[0], "to", own[1])
	}
}

// statusLocked returns the live state of w; c.mu is held.
func statusLocked(w *worker) InstanceStatus {
	st := InstanceStatus{Instance: w.inst, State: w.state, Since: w.since}
	if w.conn != nil {
		st.RTT = w.conn.RTT()
	}
	if w.health != nil {
		h := *w.health
		st.Health = &h
	}
	st.Skipped = slices.Clone(w.skipped)
	st.ProbeSkips = maps.Clone(w.probeSkips)
	st.Addrs = clonePublic(w.addrs)
	return st
}

// Status returns the live state of every instance, ordered by priority, then name.
func (c *Controller) Status() []InstanceStatus {
	c.mu.Lock()
	out := make([]InstanceStatus, 0, len(c.workers))
	for _, w := range c.workers {
		out = append(out, statusLocked(w))
	}
	c.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Lookup returns the live state of the instance. connected is false until the instance sent its first health
// report on a connection (state connecting); compatible (same major.minor) is known only while connected. ok is
// false when the instance has no connection loop (unknown ID, removed, or Run has not started).
func (c *Controller) Lookup(id string) (st InstanceStatus, compatible, connected bool, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.workers[id]
	if w == nil {
		return InstanceStatus{}, false, false, false
	}
	connected = w.conn != nil && (w.state == StateOnline || w.state == StateVersionMismatch)
	return statusLocked(w), connected && w.compatible, connected, true
}

// Reconnect drops the current connection of the instance (if any) and dials again at once.
func (c *Controller) Reconnect(id string) {
	c.mu.Lock()
	w := c.workers[id]
	if w != nil && w.conn == nil {
		w.state = StateConnecting
	}
	c.mu.Unlock()
	if w == nil {
		return
	}
	select {
	case w.kick <- struct{}{}:
	default:
	}
}

// Do sends req to the instance over a new ChanHTTP channel. A relative URL is completed with http://fleet.
// The caller closes the response body.
func (c *Controller) Do(ctx context.Context, instanceID string, req *http.Request) (*http.Response, error) {
	c.mu.Lock()
	w := c.workers[instanceID]
	var rt *http.Transport
	if w != nil {
		rt = w.rt
	}
	c.mu.Unlock()
	if w == nil {
		return nil, ErrNotFound
	}
	if rt == nil {
		return nil, ErrInstanceOffline
	}
	r := req.Clone(ctx)
	r.RequestURI = ""
	if r.URL.Scheme == "" {
		r.URL.Scheme = "http"
	}
	if r.URL.Host == "" {
		r.URL.Host = "fleet"
	}
	r.Host = ""
	return rt.RoundTrip(r)
}

// peerPush is the peers push state of one connection.
type peerPush struct {
	ctx     context.Context // ends with the connection
	mu      sync.Mutex
	running bool // a push runs or waits for its retry
	again   bool // a push was asked for while one ran: push the current list once more
}

// pushPeers sends the peer list (every instance, the receiver included) to the instance. A failed push is retried
// in the background on wg (5 s, doubling up to 2 min) until one succeeds or the connection ends: an instance with
// an old peer list refuses its new peers and dials removed ones. Pushes of one connection never overlap; a push
// asked for while one runs or waits is folded into it (every attempt reads the current list). It reports whether the
// first attempt succeeded (a folded call counts as success: the running push retries by itself).
func (c *Controller) pushPeers(p *peerPush, w *worker, id string, wg *sync.WaitGroup) bool {
	p.mu.Lock()
	if p.running {
		p.again = true
		p.mu.Unlock()
		return true
	}
	p.running, p.again = true, false
	p.mu.Unlock()
	failures := 0
	// attempt pushes until a push succeeds and no newer one was asked for (true), or a push fails (false)
	attempt := func() bool {
		for {
			err := c.pushOnce(p.ctx, w, id)
			p.mu.Lock()
			if p.ctx.Err() != nil || (err == nil && !p.again) {
				p.running, p.again = false, false
				p.mu.Unlock()
				if err == nil && failures > 0 {
					c.o.Log.Info("fleet: peers push succeeded after a retry", "instance", c.instance(w).Name)
				}
				return true
			}
			p.again = false
			p.mu.Unlock()
			if err != nil {
				failures++
				if failures == 1 {
					c.o.Log.Warn("fleet: peers push failed; retrying", "instance", c.instance(w).Name, "error", err)
				} else {
					c.o.Log.Debug("fleet: peers push failed", "instance", c.instance(w).Name, "error", err)
				}
				return false
			}
		}
	}
	if attempt() {
		return true
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for backoff := pushRetryMin; ; backoff = min(backoff*2, pushRetryMax) {
			t := time.NewTimer(backoff)
			select {
			case <-p.ctx.Done():
				t.Stop()
				p.mu.Lock()
				p.running, p.again = false, false
				p.mu.Unlock()
				return
			case <-t.C:
			}
			if attempt() {
				return
			}
		}
	}()
	return false
}

// pushOnce sends the current peer list once.
func (c *Controller) pushOnce(ctx context.Context, w *worker, id string) error {
	list, err := c.o.Repo.ListInstances(ctx)
	if err != nil {
		return err
	}
	peers := make([]Peer, 0, len(list))
	for _, i := range list {
		peers = append(peers, Peer{ID: i.ID, Name: i.Name, URL: i.URL, HostKey: i.HostKey, Priority: i.Priority})
	}
	body, err := json.Marshal(peers)
	if err != nil {
		return err
	}
	pctx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodPut, "http://fleet/fleet/peers", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(pctx, id, req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("refused with HTTP %d", resp.StatusCode)
	}
	return nil
}

// pushPeersAll pushes the peer list to every connected instance with a compatible version, in the background.
func (c *Controller) pushPeersAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.running {
		return
	}
	for id, w := range c.workers {
		if w.conn == nil || w.push == nil || !w.compatible {
			continue
		}
		p := w.push
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.pushPeers(p, w, id, &c.wg)
		}()
	}
}

func validName(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > maxInstanceName || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func dialURL(u string) string { return "wss" + strings.TrimPrefix(u, "https") }

func pairURL(u string) (string, error) {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Host == "" {
		return "", ErrConnTextInvalid
	}
	p.Path, p.RawPath, p.RawQuery, p.Fragment, p.User = "/api/fleet/pair", "", "", "", nil
	return p.String(), nil
}

// Add pairs the instance of the connection text, stores it and starts its connection loop.
func (c *Controller) Add(ctx context.Context, actor authz.Principal, text, name string) (fleetstore.Instance, error) {
	ct, err := ParseConnText(text)
	if err != nil {
		return fleetstore.Instance{}, err
	}
	target, err := pairURL(ct.URL)
	if err != nil {
		return fleetstore.Instance{}, err
	}
	name = strings.TrimSpace(name)
	if name != "" && !validName(name) {
		return fleetstore.Instance{}, ErrNameInvalid
	}
	list, err := c.o.Repo.ListInstances(ctx)
	if err != nil {
		return fleetstore.Instance{}, err
	}
	taken := map[string]bool{}
	maxPrio := 0
	for _, i := range list {
		if i.HostKey == ct.HostKeyFP {
			return fleetstore.Instance{}, fmt.Errorf("%w: it is already in this fleet as %q", ErrAlreadyManaged, i.Name)
		}
		taken[i.Name] = true
		maxPrio = max(maxPrio, i.Priority)
	}
	if name != "" && taken[name] {
		return fleetstore.Instance{}, ErrNameTaken
	}

	resp, err := c.pair(ctx, target, PairRequest{
		Secret:         ct.Secret,
		ControllerName: c.o.Name(ctx),
		ControllerKey:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.o.Identity.PublicKey()))),
	})
	if err != nil {
		return fleetstore.Instance{}, err
	}
	if resp.HostKeyFP != ct.HostKeyFP {
		return fleetstore.Instance{}, ErrHostKeyMismatch
	}
	if name == "" {
		name = uniqueName(defaultName(resp.InstanceName, ct.URL), taken)
	}

	id, err := uuid.NewV7()
	if err != nil {
		return fleetstore.Instance{}, err
	}
	inst := fleetstore.Instance{ID: id.String(), Name: name, URL: ct.URL, HostKey: ct.HostKeyFP, Priority: maxPrio + 1, Version: resp.Version}
	if err := c.o.Repo.CreateInstance(ctx, &inst); err != nil {
		c.o.Log.Warn("fleet: instance paired but not stored; remove the controller on the instance and pair again",
			"instance", name, "error", err)
		if store.IsUniqueViolation(err) {
			return fleetstore.Instance{}, ErrNameTaken
		}
		return fleetstore.Instance{}, err
	}
	c.audit(ctx, actor, "fleet.instance_added", inst.ID, map[string]any{"name": inst.Name})
	c.mu.Lock()
	c.startLocked(inst)
	c.mu.Unlock()
	c.refreshAuto()
	c.pushPeersAll()
	return inst, nil
}

func defaultName(instanceName, connURL string) string {
	if n := strings.TrimSpace(instanceName); validName(n) {
		return n
	}
	if u, err := url.Parse(connURL); err == nil && validName(u.Hostname()) {
		return u.Hostname()
	}
	return "instance"
}

func uniqueName(base string, taken map[string]bool) string {
	if !taken[base] {
		return base
	}
	for n := 2; ; n++ {
		suffix := " (" + strconv.Itoa(n) + ")"
		cand := base
		if utf8.RuneCountInString(cand)+len(suffix) > maxInstanceName {
			cand = string([]rune(cand)[:maxInstanceName-len(suffix)])
		}
		if cand += suffix; !taken[cand] {
			return cand
		}
	}
}

// pair posts the pairing request and maps the socket's answers to errors.
func (c *Controller) pair(ctx context.Context, target string, body PairRequest) (PairResponse, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return PairResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(b))
	if err != nil {
		return PairResponse{}, ErrConnTextInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.pairClient.Do(req)
	if err != nil {
		return PairResponse{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPairAnswer))
	if err != nil {
		return PairResponse{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	if resp.StatusCode == http.StatusOK {
		var pr PairResponse
		if err := json.Unmarshal(raw, &pr); err != nil || pr.HostKeyFP == "" {
			return PairResponse{}, fmt.Errorf("%w: the answer is not a fleet pairing answer", ErrUnreachable)
		}
		return pr, nil
	}
	var p struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(raw, &p)
	switch p.Code {
	case "fleet_pairing_invalid", "fleet_not_open":
		return PairResponse{}, ErrPairingInvalid
	case "fleet_already_managed", "fleet_role_in_use":
		return PairResponse{}, fmt.Errorf("%w: %s", ErrAlreadyManaged, cut(p.Detail, 200))
	case "rate_limited":
		return PairResponse{}, fmt.Errorf("%w: too many attempts, try again later", ErrUnreachable)
	}
	return PairResponse{}, fmt.Errorf("%w: HTTP %d", ErrUnreachable, resp.StatusCode)
}

// Remove asks a connected instance to leave the fleet, stops its loop and deletes it.
func (c *Controller) Remove(ctx context.Context, actor authz.Principal, id string) error {
	inst, err := c.o.Repo.GetInstance(ctx, id)
	if err != nil {
		return err
	}
	left := false
	lctx, cancel := context.WithTimeout(ctx, leaveTimeout)
	req, err := http.NewRequestWithContext(lctx, http.MethodPost, "http://fleet/fleet/leave", nil)
	if err == nil {
		resp, err := c.Do(lctx, id, req)
		switch {
		case err == nil:
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			left = resp.StatusCode/100 == 2
			if !left {
				c.o.Log.Warn("fleet: instance refused to leave", "instance", inst.Name, "status", resp.StatusCode)
			}
		case errors.Is(err, ErrInstanceOffline), errors.Is(err, ErrNotFound):
		default:
			c.o.Log.Warn("fleet: leave request failed", "instance", inst.Name, "error", err)
		}
	}
	cancel()

	c.mu.Lock()
	w := c.workers[id]
	delete(c.workers, id)
	c.mu.Unlock()
	if w != nil {
		w.cancel()
		<-w.done
	}
	if err := c.o.Repo.DeleteInstance(ctx, id); err != nil {
		return err
	}
	if c.o.Cache != nil {
		c.o.Cache.Forget(ctx, id)
	}
	if lc := c.live.Load(); lc != nil {
		lc.forget(id)
	}
	if err := c.o.Repo.DropShareInstance(ctx, id); err != nil {
		c.o.Log.Warn("fleet: drop a removed instance from the share choices", "instance", inst.Name, "error", err)
	}
	c.o.Events.Resolve(events.FleetInstanceOffline, id)
	for _, check := range checkOrder {
		c.o.Events.Resolve(events.FleetInstanceUnhealthy, id+":"+check)
	}
	c.audit(ctx, actor, "fleet.instance_removed", id, map[string]any{"name": inst.Name, "left": left})
	c.refreshAuto()
	c.refreshSelf(true)
	c.pushPeersAll()
	return nil
}

// Update renames the instance and/or changes its priority; the peer list is pushed to all instances again.
func (c *Controller) Update(ctx context.Context, actor authz.Principal, id string, name *string, priority *int) error {
	inst, err := c.o.Repo.GetInstance(ctx, id)
	if err != nil {
		return err
	}
	changes := map[string]any{}
	if name != nil {
		n := strings.TrimSpace(*name)
		if !validName(n) {
			return ErrNameInvalid
		}
		if n != inst.Name {
			changes["name"] = n
			inst.Name = n
		}
	}
	if priority != nil {
		if *priority < 1 {
			return ErrPriorityInvalid
		}
		if *priority != inst.Priority {
			changes["priority"] = *priority
			inst.Priority = *priority
		}
	}
	if len(changes) == 0 {
		return nil
	}
	if err := c.o.Repo.UpdateInstance(ctx, inst); err != nil {
		if store.IsUniqueViolation(err) {
			return ErrNameTaken
		}
		return err
	}
	c.mu.Lock()
	if w := c.workers[id]; w != nil {
		w.inst.Name, w.inst.Priority = inst.Name, inst.Priority
	}
	c.mu.Unlock()
	c.audit(ctx, actor, "fleet.instance_updated", id, changes)
	c.pushPeersAll()
	return nil
}

// versionCompatible: same major.minor; "dev" or an unknown version matches anything; versions that are not
// semver must be equal.
func versionCompatible(a, b string) bool {
	if a == "" || b == "" || a == "dev" || b == "dev" {
		return true
	}
	ma, okA := majorMinor(a)
	mb, okB := majorMinor(b)
	if !okA || !okB {
		return a == b
	}
	return ma == mb
}

func majorMinor(v string) (string, bool) {
	parts := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
	if len(parts) < 2 {
		return "", false
	}
	minor, _, _ := strings.Cut(parts[1], "-")
	if _, err := strconv.Atoi(parts[0]); err != nil {
		return "", false
	}
	if _, err := strconv.Atoi(minor); err != nil {
		return "", false
	}
	return parts[0] + "." + minor, true
}

// ---- automatic fleet addresses (F6 Task 4, Ruling R2, goal 11) ----

// WatchURLs is the host watcher owner of the instance URL host names.
const WatchURLs = "fleet.urls"

// PublicAddrs are the public addresses of an instance as the controller sees them.
type PublicAddrs struct {
	// Peer is the address the controller's last dial reached (empty before the first dial).
	Peer string `json:"peer"`
	// URL are the addresses of the instance URL's host: the IP literal, or its A/AAAA answers (last good answer).
	URL []string `json:"url"`
	// At is the time of the last dial (unix ms; 0 = none).
	At int64 `json:"at"`
}

func clonePublic(p PublicAddrs) PublicAddrs {
	p.URL = slices.Clone(p.URL)
	return p
}

// autoDoc is kv fleet.auto_addrs on the controller: the union handed to the scanners and, per instance, its addresses
// (so a restart keeps the list until the instances were dialed and their names resolved again).
type autoDoc struct {
	Addrs     []string               `json:"addrs"`
	Instances map[string]PublicAddrs `json:"instances,omitempty"`
}

// peerAddr returns the canonical address of a remote address ("" when it has none).
func peerAddr(a net.Addr) string {
	if a == nil {
		return ""
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return ""
	}
	return ap.Addr().WithZone("").Unmap().String()
}

// urlHost returns the IP literal of the URL's host, or its lowercased host name.
func urlHost(u string) (netip.Addr, string) {
	pu, err := url.Parse(u)
	if err != nil {
		return netip.Addr{}, ""
	}
	h := pu.Hostname()
	if a, err := netip.ParseAddr(h); err == nil {
		return a.WithZone("").Unmap(), ""
	}
	return netip.Addr{}, strings.TrimSuffix(strings.ToLower(h), ".")
}

// autoAddrs returns the automatic fleet addresses: for every instance the addresses of its URL host and the peer
// address of its last dial, distinct, sorted, at most maxAutoAddrs.
func autoAddrs(list map[string]PublicAddrs) []string {
	var out []string
	for _, p := range list {
		out = append(out, p.URL...)
		out = append(out, p.Peer)
	}
	out = UnionAddrs(out)
	if len(out) > maxAutoAddrs {
		out = out[:maxAutoAddrs]
	}
	return orEmpty(out)
}

// viaProxy reports whether a dial of u (https) with client goes through a proxy: the transport's Proxy names one, or the
// transport is not an *http.Transport (unknown). A nil client is transport.Dial's default client (env proxies).
func viaProxy(client *http.Client, u string) bool {
	rt := http.DefaultTransport
	if client != nil && client.Transport != nil {
		rt = client.Transport
	}
	tr, ok := rt.(*http.Transport)
	if !ok {
		return true
	}
	if tr.Proxy == nil {
		return false
	}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return true
	}
	p, err := tr.Proxy(req)
	return err != nil || p != nil
}

// peerOf returns the recorded peer address of w.
func (c *Controller) peerOf(w *worker) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return w.addrs.Peer
}

// setPeer records the peer address of a successful dial ("" clears it).
func (c *Controller) setPeer(w *worker, peer string) {
	c.mu.Lock()
	w.addrs.Peer, w.addrs.At = peer, c.o.Now().UnixMilli()
	c.mu.Unlock()
	c.refreshAuto()
}

// refreshAuto updates the URL addresses of every instance (IP literal or the host watcher's answer; a name without an
// answer keeps its last list), hands the URL names to the host watcher, stores kv fleet.auto_addrs when something
// changed and, when the union changed, hands it to OnAutoAddrs and starts a share sync (SharedAllow.Auto).
func (c *Controller) refreshAuto() {
	c.autoMu.Lock()
	defer c.autoMu.Unlock()
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return
	}
	var names []string
	inst := make(map[string]PublicAddrs, len(c.workers))
	for id, w := range c.workers {
		ip, name := urlHost(w.inst.URL)
		switch {
		case ip.IsValid():
			w.addrs.URL = []string{ip.String()}
		case name != "":
			names = append(names, name)
			if c.o.HostWatch != nil {
				if r := c.o.HostWatch.Get(name); len(r.Addrs) > 0 {
					l := make([]string, len(r.Addrs))
					for i, a := range r.Addrs {
						l[i] = a.String()
					}
					w.addrs.URL = l
				}
			}
		}
		inst[id] = clonePublic(w.addrs)
	}
	c.mu.Unlock()
	if c.o.HostWatch != nil {
		c.o.HostWatch.Set(WatchURLs, UnionAddrs(names))
	}
	addrs := autoAddrs(inst)
	doc := autoDoc{Addrs: addrs, Instances: inst}
	var cur autoDoc
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.o.Repo.GetJSON(ctx, autoAddrsKey, &cur); err != nil || !sameAutoDoc(cur, doc) {
		if err := c.o.Repo.PutJSON(ctx, autoAddrsKey, doc); err != nil {
			c.o.Log.Error("fleet: store the automatic fleet addresses", "error", err)
		}
	}
	if slices.Equal(addrs, c.autoList) {
		return
	}
	c.autoList = addrs
	if c.o.OnAutoAddrs != nil {
		c.o.OnAutoAddrs(slices.Clone(addrs))
	}
	c.SharesChanged()
}

func sameAutoDoc(a, b autoDoc) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

// autoReset drops the automatic fleet addresses after the fleet reset (the kv key is gone with it).
func (c *Controller) autoReset() {
	c.autoMu.Lock()
	c.autoList = nil
	c.selfAddr = ""
	c.autoMu.Unlock()
	c.mu.Lock()
	c.savedAddrs = nil
	c.mu.Unlock()
	if c.o.OnAutoAddrs != nil {
		c.o.OnAutoAddrs(nil)
	}
	if c.o.OnSelfAddr != nil {
		c.o.OnSelfAddr("")
	}
}

// refreshSelf stores this controller's public address as its instances see it (MajorityAddr of ControllerAddresses,
// kv fleet.self_addr) and hands it to OnSelfAddr when it changed. Without a majority the stored address stays (after a
// restart the instances report one after another), unless removed is set (an instance was removed): then it goes.
// Never called under c.mu (lock order autoMu → mu, like refreshAuto; OnSelfAddr runs under autoMu, so the changes
// arrive in order).
func (c *Controller) refreshSelf(removed bool) {
	if c.o.OnSelfAddr == nil {
		return
	}
	c.autoMu.Lock()
	defer c.autoMu.Unlock()
	addr := MajorityAddr(c.ControllerAddresses())
	if addr == c.selfAddr || (addr == "" && !removed) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	if addr == "" {
		err = c.o.Repo.DeleteKey(ctx, selfAddrKey)
	} else {
		err = c.o.Repo.PutJSON(ctx, selfAddrKey, map[string]string{"addr": addr})
	}
	if err != nil {
		c.o.Log.Error("fleet: store the controller's own address", "error", err)
	}
	c.selfAddr = addr
	c.o.OnSelfAddr(addr)
}

// ControllerAddress is one address the instances report for this controller, with how many instances report it.
type ControllerAddress struct {
	Addr      string
	Instances int
}

// ControllerAddresses returns the distinct controller addresses the instances saw at their last connect (Health
// controller_addr), with the number of instances that report each, most reported first.
func (c *Controller) ControllerAddresses() []ControllerAddress {
	n := map[string]int{}
	for _, st := range c.Status() {
		if st.Health != nil && st.Health.ControllerAddr != "" {
			n[st.Health.ControllerAddr]++
		}
	}
	out := make([]ControllerAddress, 0, len(n))
	for a, k := range n {
		out = append(out, ControllerAddress{Addr: a, Instances: k})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Instances != out[j].Instances {
			return out[i].Instances > out[j].Instances
		}
		return out[i].Addr < out[j].Addr
	})
	return out
}

// MajorityAddr returns the address that at least two instances report and more than half of the reports name, when
// it is public; else "" (a single report never decides). It is the controller's own public address: the DNS records
// of the controller's hosts point to it and it is one of the controller's automatic fleet addresses (OnSelfAddr).
func MajorityAddr(reports []ControllerAddress) string {
	total, best := 0, ControllerAddress{}
	for _, r := range reports {
		total += r.Instances
		if r.Instances > best.Instances {
			best = r
		}
	}
	if best.Instances < 2 || best.Instances*2 <= total {
		return ""
	}
	a, err := netip.ParseAddr(best.Addr)
	if err != nil || !dnscheck.Public(a) {
		return ""
	}
	return a.WithZone("").Unmap().String()
}
