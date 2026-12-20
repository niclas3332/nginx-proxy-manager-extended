package fleet

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/configdoc"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/notify"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

// Kinds of shared objects (fleet_copies.kind).
const (
	KindChannel      = notify.FleetKindChannel
	KindRule         = notify.FleetKindRule
	KindSubscription = notify.FleetKindSubscription

	KindCertificate   = fleetapply.KindCertificate
	KindDNSCredential = fleetapply.KindDNSCredential
	KindAccessList    = fleetapply.KindAccessList
)

// Share modes (fleet_shares.mode).
const (
	ShareNone     = "none"
	ShareAll      = "all"
	ShareSelected = "selected"
)

// SharedWith reports whether the object of kind is shared with the instance. Without a row notification channels
// are shared with every instance and everything else with none; none shares with nobody, all with every instance,
// selected with the listed ones.
func SharedWith(s *fleetstore.Share, kind, instanceID string) bool {
	if s == nil {
		return kind == KindChannel
	}
	switch s.Mode {
	case ShareAll:
		return true
	case ShareSelected:
		return slices.Contains(s.Instances, instanceID)
	}
	return false
}

const (
	shareDebounce  = time.Second
	shareTimeout   = 60 * time.Second
	maxSharesBody  = 16 << 20
	maxSharesState = 4 << 20
)

// SharedChannel is a notification channel of the controller, with its secrets.
type SharedChannel struct {
	OriginID string            `json:"origin_id"`
	Name     string            `json:"name"`
	Type     string            `json:"type"`
	Enabled  bool              `json:"enabled"`
	Config   map[string]string `json:"config"`
	Secrets  map[string]string `json:"secrets"`
	Hash     string            `json:"hash"`
}

// SharedRule is a notification rule of the controller. Hosts are named by their natural key (HostKeyOf),
// channels by their controller IDs.
type SharedRule struct {
	OriginID         string   `json:"origin_id"`
	Name             string   `json:"name"`
	Enabled          bool     `json:"enabled"`
	EventTypes       []string `json:"event_types"`
	HostKeys         []string `json:"host_keys"`
	ChannelOriginIDs []string `json:"channel_origin_ids"`
	RepeatMinutes    int      `json:"repeat_minutes"`
	QuietStart       string   `json:"quiet_start"`
	QuietEnd         string   `json:"quiet_end"`
	Hash             string   `json:"hash"`
}

// SharedSub is a browser push subscription of a webpush channel of the controller, with its keys.
type SharedSub struct {
	OriginID        string `json:"origin_id"`
	ChannelOriginID string `json:"channel_origin_id"`
	Label           string `json:"label"`
	Endpoint        string `json:"endpoint"`
	P256dh          string `json:"p256dh"`
	Auth            string `json:"auth"`
	Hash            string `json:"hash"`
}

// ShareSet is what the controller shares. It holds secrets and travels only inside the fleet SSH connection.
// VAPIDPrivate is the controller's VAPID private key (base64url raw); webpush channel copies sign with it.
type ShareSet struct {
	Channels     []SharedChannel `json:"channels"`
	Rules        []SharedRule    `json:"rules"`
	Subs         []SharedSub     `json:"subs"`
	VAPIDPrivate string          `json:"vapid_private,omitempty"`
}

// CopyState is one copy an instance holds: kind, controller ID and the hash of the copied content.
type CopyState struct {
	Kind     string `json:"kind"`
	OriginID string `json:"origin_id"`
	Hash     string `json:"hash"`
}

// CopyRef names a copy to delete.
type CopyRef struct {
	Kind     string `json:"kind"`
	OriginID string `json:"origin_id"`
}

// sharesState is the answer of GET and PUT /fleet/shares.
type sharesState struct {
	Copies  []CopyState `json:"copies"`
	Skipped []string    `json:"skipped"`
}

// sharesUpdate is the body of PUT /fleet/shares.
type sharesUpdate struct {
	Set    ShareSet  `json:"set"`
	Delete []CopyRef `json:"delete"`
}

func hashJSON(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// hashKeyed is the HMAC-SHA256 of v's JSON under key. Hashes of items that hold secrets (channel secrets, push
// keys) travel to the instances and are stored there, so they must not allow an offline guess of a low-entropy secret.
func hashKeyed(key []byte, v any) string {
	b, _ := json.Marshal(v)
	mac := hmac.New(sha256.New, key)
	mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}

func (c SharedChannel) hash(key []byte) string { c.Hash = ""; return hashKeyed(key, c) }
func (r SharedRule) hash(key []byte) string    { r.Hash = ""; return hashKeyed(key, r) }
func (s SharedSub) hash(key []byte) string     { s.Hash = ""; return hashKeyed(key, s) }

// shareHashKey derives the key of the share hashes from the instance identity: SHA-256 of the signature over a fixed
// text (Ed25519 signatures are deterministic, so nothing needs to be stored). Hashes of the old format (plain
// SHA-256) never match, so the first reconcile after an update resends every item once.
func shareHashKey(identity ssh.Signer) ([]byte, error) {
	sig, err := identity.Sign(nil, []byte("npme-fleet-share-hash-v1"))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(sig.Blob)
	return sum[:], nil
}

// ---- hosts ----

// HostLister lists the hosts (*proxy.Service).
type HostLister interface {
	ListHosts(ctx context.Context) ([]hosts.Host, error)
}

// HostKeyOf is the natural key of a host (configdoc.HostKey): kind and sorted domains, for streams port and protocol.
func HostKeyOf(h hosts.Host) string {
	port, proto := 0, ""
	if h.Stream != nil {
		port, proto = h.Stream.Port, h.Stream.Protocol
	}
	return configdoc.HostKey(string(h.Kind), h.Domains, port, proto)
}

// HostKeysFunc returns the hostKeys function of NewNotifyShareSource: the keys of the hosts with the given IDs;
// IDs of hosts that no longer exist are left out.
func HostKeysFunc(l HostLister) func(ctx context.Context, ids []string) ([]string, error) {
	return func(ctx context.Context, ids []string) ([]string, error) {
		list, err := l.ListHosts(ctx)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, h := range list {
			if slices.Contains(ids, h.ID) {
				out = append(out, HostKeyOf(h))
			}
		}
		return out, nil
	}
}

// HostIDsFunc returns ShareApplierOptions.HostIDs: host key → ID of the local host.
func HostIDsFunc(l HostLister) func(ctx context.Context) (map[string]string, error) {
	return func(ctx context.Context) (map[string]string, error) {
		list, err := l.ListHosts(ctx)
		if err != nil {
			return nil, err
		}
		out := make(map[string]string, len(list))
		for _, h := range list {
			out[HostKeyOf(h)] = h.ID
		}
		return out, nil
	}
}

// ---- controller side ----

// ShareSource provides the objects the controller shares with its instances.
type ShareSource interface {
	// Snapshot returns what is shared with the instance.
	Snapshot(ctx context.Context, instanceID string) (ShareSet, error)
}

type notifySource struct {
	n        *notify.Service
	hostKeys func(ctx context.Context, ids []string) ([]string, error)
	hashKey  []byte
	shares   *fleetstore.Repo
}

// NewNotifyShareSource shares every notification channel (with secrets), rule and push subscription of n and its
// VAPID key. hostKeys turns host IDs into host keys (see HostKeysFunc). It panics when n or hostKeys is nil: a
// missing host lookup would drop every rule with a host filter without a trace, so it is a wiring error. The item
// hashes are keyed with a key derived from identity. shares holds the share choice per channel (nil = every channel
// goes to every instance).
func NewNotifyShareSource(n *notify.Service, hostKeys func(ctx context.Context, ids []string) ([]string, error), identity ssh.Signer, shares *fleetstore.Repo) ShareSource {
	if n == nil || hostKeys == nil || identity == nil {
		panic("fleet: NewNotifyShareSource needs a notify service, a host key function and the identity")
	}
	key, err := shareHashKey(identity)
	if err != nil {
		panic("fleet: derive the share hash key: " + err.Error())
	}
	return notifySource{n: n, hostKeys: hostKeys, hashKey: key, shares: shares}
}

func (s notifySource) Snapshot(ctx context.Context, instanceID string) (ShareSet, error) {
	fs, err := s.n.FleetShare(ctx)
	if err != nil {
		return ShareSet{}, err
	}
	rows := map[string]*fleetstore.Share{}
	if s.shares != nil {
		list, err := s.shares.ListShares(ctx)
		if err != nil {
			return ShareSet{}, err
		}
		for i := range list {
			if list[i].Kind == KindChannel {
				rows[list[i].ObjectID] = &list[i]
			}
		}
	}
	set := ShareSet{VAPIDPrivate: fs.VAPIDPrivate}
	shared := map[string]bool{}
	for _, c := range fs.Channels {
		if !SharedWith(rows[c.ID], KindChannel, instanceID) {
			continue
		}
		sc := SharedChannel{OriginID: c.ID, Name: c.Name, Type: c.Type, Enabled: c.Enabled,
			Config: maps.Clone(c.Config), Secrets: maps.Clone(c.Secrets)}
		sc.Hash = sc.hash(s.hashKey)
		set.Channels = append(set.Channels, sc)
		shared[c.ID] = true
	}
	for _, sub := range fs.Subscriptions {
		if !shared[sub.ChannelID] {
			continue
		}
		ss := SharedSub{OriginID: sub.ID, ChannelOriginID: sub.ChannelID, Label: sub.Label, Endpoint: sub.Endpoint,
			P256dh: sub.P256DH, Auth: sub.Auth}
		ss.Hash = ss.hash(s.hashKey)
		set.Subs = append(set.Subs, ss)
	}
	for _, r := range fs.Rules {
		var chans []string
		for _, id := range r.ChannelIDs {
			if shared[id] {
				chans = append(chans, id)
			}
		}
		if len(chans) == 0 {
			continue // its channels are not readable; nothing to send through
		}
		var keys []string
		if len(r.HostIDs) > 0 {
			if keys, err = s.hostKeys(ctx, r.HostIDs); err != nil {
				return ShareSet{}, err
			}
			if len(keys) == 0 {
				continue // every host of the filter is gone: the rule matches nothing (an empty filter would match all)
			}
			sort.Strings(keys)
		}
		sort.Strings(chans)
		sr := SharedRule{OriginID: r.ID, Name: r.Name, Enabled: r.Enabled, EventTypes: slices.Clone(r.EventTypes),
			HostKeys: keys, ChannelOriginIDs: chans, RepeatMinutes: r.RepeatMinutes, QuietStart: r.QuietStart, QuietEnd: r.QuietEnd}
		sr.Hash = sr.hash(s.hashKey)
		set.Rules = append(set.Rules, sr)
	}
	return set, nil
}

// diffShares returns the items of set the instance does not hold with the same hash, and the copies it holds
// that set no longer has.
func diffShares(set ShareSet, state []CopyState) (ShareSet, []CopyRef) {
	have := map[CopyRef]string{}
	for _, c := range state {
		have[CopyRef{Kind: c.Kind, OriginID: c.OriginID}] = c.Hash
	}
	want := map[CopyRef]bool{}
	differs := func(kind, origin, hash string) bool {
		ref := CopyRef{Kind: kind, OriginID: origin}
		want[ref] = true
		h, ok := have[ref]
		return !ok || h != hash
	}
	var out ShareSet
	webpush := false
	for _, c := range set.Channels {
		if differs(KindChannel, c.OriginID, c.Hash) {
			out.Channels = append(out.Channels, c)
			webpush = webpush || c.Type == "webpush"
		}
	}
	for _, s := range set.Subs {
		if differs(KindSubscription, s.OriginID, s.Hash) {
			out.Subs = append(out.Subs, s)
		}
	}
	for _, r := range set.Rules {
		if differs(KindRule, r.OriginID, r.Hash) {
			out.Rules = append(out.Rules, r)
		}
	}
	if webpush {
		out.VAPIDPrivate = set.VAPIDPrivate
	}
	var del []CopyRef
	for _, c := range state {
		if ref := (CopyRef{Kind: c.Kind, OriginID: c.OriginID}); !want[ref] {
			del = append(del, ref)
		}
	}
	return out, del
}

// SharesChanged reconciles every connected instance one second after the first call of a burst (the notify change
// hook); later calls in that second join it, as the snapshot is read when the timer fires.
func (c *Controller) SharesChanged() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.running || c.o.Shares == nil || c.shareTimer != nil {
		return
	}
	c.shareTimer = time.AfterFunc(shareDebounce, c.reconcileAll)
}

func (c *Controller) reconcileAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.shareTimer = nil
	if !c.running {
		return
	}
	ctx := c.runCtx
	for id, w := range c.workers {
		if w.conn == nil || !w.compatible {
			continue
		}
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			if err := c.Reconcile(ctx, id); err != nil && ctx.Err() == nil {
				c.o.Log.Warn("fleet: reconcile", "instance", c.instance(w).Name, "error", err)
			}
		}()
	}
}

// Reconcile brings the shared objects of a connected instance up to date: it reads the copies the instance
// holds and sends what differs. An instance that is offline or runs an incompatible version is skipped.
func (c *Controller) Reconcile(ctx context.Context, instanceID string) error {
	if c.o.Shares == nil {
		return nil
	}
	c.mu.Lock()
	w := c.workers[instanceID]
	ready := w != nil && w.conn != nil && w.compatible
	c.mu.Unlock()
	if !ready {
		return nil
	}
	w.shareMu.Lock()
	defer w.shareMu.Unlock()

	set, err := c.o.Shares.Snapshot(ctx, instanceID)
	if err != nil {
		return fmt.Errorf("read shared objects: %w", err)
	}
	var state sharesState
	if err := c.sharesCall(ctx, instanceID, http.MethodGet, nil, &state); err != nil {
		return err
	}
	changed, del := diffShares(set, state.Copies)
	if len(changed.Channels)+len(changed.Subs)+len(changed.Rules)+len(del) > 0 {
		body, err := json.Marshal(sharesUpdate{Set: changed, Delete: del})
		if err != nil {
			return err
		}
		if err := c.sharesCall(ctx, instanceID, http.MethodPut, body, &state); err != nil {
			return err
		}
	}
	c.mu.Lock()
	w.skipped = slices.Clone(state.Skipped)
	c.mu.Unlock()
	return nil
}

func (c *Controller) sharesCall(ctx context.Context, id, method string, body []byte, out *sharesState) error {
	sctx, cancel := context.WithTimeout(ctx, shareTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(sctx, method, "http://fleet/fleet/shares", rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(sctx, id, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSharesState))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var p struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(raw, &p)
		return fmt.Errorf("%s /fleet/shares: HTTP %d %s", method, resp.StatusCode, p.Code)
	}
	return json.Unmarshal(raw, out)
}

// ---- instance side ----

// ShareApplierOptions configures a ShareApplier.
type ShareApplierOptions struct {
	Repo   *fleetstore.Repo
	Notify *notify.Service
	// HostIDs maps host keys (HostKeyOf) to the IDs of the local hosts (see HostIDsFunc); nil = no hosts.
	HostIDs func(ctx context.Context) (map[string]string, error)
	Log     *slog.Logger
}

// ShareApplier keeps the copies of the controller's notification channels, rules and push subscriptions on a
// managed instance. Copies are normal notify objects; only fleet_copies links them to the controller.
type ShareApplier struct {
	o  ShareApplierOptions
	mu sync.Mutex // one State or Apply at a time

	stateMu  sync.Mutex
	selfName func(ctx context.Context) string
	selfID   func() string
	skipped  []string // of the last Apply
}

var fleetActor = proxy.Actor{Principal: systemActor, IP: "fleet"}

// NewShareApplier returns a ShareApplier and sets the push link path of copied webpush channels on o.Notify.
func NewShareApplier(o ShareApplierOptions) *ShareApplier {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	a := &ShareApplier{o: o}
	if o.Notify != nil {
		o.Notify.SetFleetPushPath(a.pushPath)
	}
	return a
}

func (a *ShareApplier) setSelf(name func(ctx context.Context) string, id func() string) {
	a.stateMu.Lock()
	a.selfName, a.selfID = name, id
	a.stateMu.Unlock()
}

// pushPath is the link of pushes through a copied webpush channel: the event's page on this instance in the
// controller's UI (pushLink), or the instance on the controller's Fleet page while its ID is not known.
func (a *ShareApplier) pushPath(ctx context.Context, eventPath string) string {
	a.stateMu.Lock()
	nameFn, idFn := a.selfName, a.selfID
	a.stateMu.Unlock()
	if idFn != nil {
		if id := idFn(); id != "" {
			return pushLink(id, eventPath)
		}
	}
	name := ""
	if nameFn != nil {
		name = nameFn(ctx)
	}
	if name == "" {
		return "/fleet"
	}
	return "/fleet?instance=" + url.QueryEscape(name)
}

// detailRoute matches the controller UI's detail pages that it also serves under /i/<instance> (web router
// detailRoutes); list pages read the instance from ?instance= instead.
var detailRoute = regexp.MustCompile(`^/(?:hosts/[^/]+|access-lists/[^/]+|sites/[^/]+(?:/(?:deploy|git|settings))?|` +
	`apps/[^/]+(?:/(?:logs|versions|env|resources|git|settings))?|builds/[^/]+|certificates/[^/]+|` +
	`uptime/monitors/[^/]+(?:/edit)?)$`)

// pushLink is the controller UI path of eventPath on instance id: /i/<id><eventPath> for a detail page, else
// eventPath with instance=<id> added to its query; an empty or unusable path opens /fleet.
func pushLink(id, eventPath string) string {
	if eventPath == "" || !strings.HasPrefix(eventPath, "/") || strings.HasPrefix(eventPath, "//") {
		return "/fleet"
	}
	u, err := url.Parse(eventPath)
	if err != nil {
		return "/fleet"
	}
	if detailRoute.MatchString(u.Path) && u.Path != "/apps/runtimes" && u.Path != "/apps/protections" {
		return "/i/" + url.PathEscape(id) + eventPath
	}
	if u.RawQuery != "" {
		u.RawQuery += "&"
	}
	u.RawQuery += "instance=" + url.QueryEscape(id)
	return u.String()
}

// IsManaged reports whether the notify object is a copy of the controller (notify.Service.SetManagedCheck). A
// read error counts as managed, so a copy is never changed by mistake.
func (a *ShareApplier) IsManaged(ctx context.Context, kind, id string) bool {
	_, ok, err := a.o.Repo.CopyByLocal(ctx, kind, id)
	if err != nil {
		a.o.Log.Warn("fleet: read shared copy", "kind", kind, "error", err)
		return true
	}
	return ok
}

var shareKinds = []string{KindChannel, KindSubscription, KindRule}

// local is what exists locally: channel IDs, rule IDs and subscription ID → channel ID.
type local struct {
	chans, rules map[string]bool
	subs         map[string]string
}

func (a *ShareApplier) loadLocal(ctx context.Context) (local, error) {
	l := local{chans: map[string]bool{}, rules: map[string]bool{}, subs: map[string]string{}}
	chans, err := a.o.Notify.ListChannels(ctx)
	if err != nil {
		return local{}, err
	}
	for _, c := range chans {
		l.chans[c.ID] = true
		if c.Type != "webpush" {
			continue
		}
		subs, err := a.o.Notify.ListSubscriptions(ctx, c.ID)
		if err != nil {
			return local{}, err
		}
		for _, s := range subs {
			l.subs[s.ID] = c.ID
		}
	}
	rules, err := a.o.Notify.ListRules(ctx)
	if err != nil {
		return local{}, err
	}
	for _, r := range rules {
		l.rules[r.ID] = true
	}
	return l, nil
}

func (l local) exists(kind, id string) bool {
	switch kind {
	case KindChannel:
		return l.chans[id]
	case KindRule:
		return l.rules[id]
	case KindSubscription:
		_, ok := l.subs[id]
		return ok
	}
	return false
}

// copies returns the copies per kind and origin ID whose local object exists. With prune, rows whose object is
// gone (an expired push subscription, a channel deleted with its subscriptions) are deleted.
func (a *ShareApplier) copies(ctx context.Context, l local, prune bool) (map[string]map[string]fleetstore.Copy, error) {
	out := map[string]map[string]fleetstore.Copy{}
	for _, kind := range shareKinds {
		list, err := a.o.Repo.ListCopies(ctx, kind)
		if err != nil {
			return nil, err
		}
		out[kind] = map[string]fleetstore.Copy{}
		for _, c := range list {
			if l.exists(kind, c.LocalID) {
				out[kind][c.OriginID] = c
				continue
			}
			if prune {
				if err := a.o.Repo.DeleteCopy(ctx, a.o.Repo.DB(), kind, c.OriginID); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

// State returns the copies this instance holds (only those whose local object exists) and the items the last
// Apply skipped, as text for the Fleet page.
func (a *ShareApplier) State(ctx context.Context) ([]CopyState, []string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	l, err := a.loadLocal(ctx)
	if err != nil {
		return nil, nil, err
	}
	m, err := a.copies(ctx, l, false)
	if err != nil {
		return nil, nil, err
	}
	out := []CopyState{}
	for _, kind := range shareKinds {
		for _, c := range m[kind] {
			out = append(out, CopyState{Kind: kind, OriginID: c.OriginID, Hash: c.Hash})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].OriginID < out[j].OriginID
	})
	a.stateMu.Lock()
	skipped := append([]string{}, a.skipped...)
	a.stateMu.Unlock()
	return out, skipped, nil
}

// skippable errors are about the item (validation, a name used by a local object), not about the instance.
func skippable(err error) bool {
	return errors.Is(err, hosts.ErrInvalid) || errors.Is(err, hosts.ErrNameTaken) || errors.Is(err, notify.ErrInvalidTemplate) ||
		errors.Is(err, notify.ErrInUse) || errors.Is(err, notify.ErrSubscriptionLocal)
}

func skipText(err error) string {
	if errors.Is(err, hosts.ErrNameTaken) {
		return "the name is used by a local object"
	}
	return cut(err.Error(), 200)
}

// applyRun is the state of one Apply.
type applyRun struct {
	a       *ShareApplier
	set     ShareSet
	copies  map[string]map[string]fleetstore.Copy
	subChan map[string]string // local subscription ID → local channel ID
	hostIDs map[string]string // nil until loaded
	done    map[CopyRef]bool
	skipped []string
	retry   bool // an item hit a name conflict; try again after the deletes
}

// commit returns a ctx whose notify writes also store the copy row (kind, origin) in the same transaction.
func (r *applyRun) commit(ctx context.Context, kind, origin, hash string) context.Context {
	return notify.WithFleetCommit(ctx, func(ctx context.Context, tx *sql.Tx, localID string) error {
		if err := r.a.o.Repo.PutCopy(ctx, tx, fleetstore.Copy{Kind: kind, LocalID: localID, OriginID: origin, Hash: hash}); err != nil {
			return err
		}
		r.copies[kind][origin] = fleetstore.Copy{Kind: kind, LocalID: localID, OriginID: origin, Hash: hash}
		return nil
	})
}

// uncommit returns a ctx whose notify delete also deletes the copy row (kind, origin) in the same transaction.
func (r *applyRun) uncommit(ctx context.Context, kind, origin string) context.Context {
	return notify.WithFleetCommit(ctx, func(ctx context.Context, tx *sql.Tx, _ string) error {
		if err := r.a.o.Repo.DeleteCopy(ctx, tx, kind, origin); err != nil {
			return err
		}
		delete(r.copies[kind], origin)
		return nil
	})
}

// result handles the error of one item: nil marks it done, a skippable error is reported (a name conflict is
// tried again once), anything else ends the Apply.
func (r *applyRun) result(ref CopyRef, what string, err error) error {
	switch {
	case err == nil:
		r.done[ref] = true
		return nil
	case skippable(err):
		if errors.Is(err, hosts.ErrNameTaken) {
			r.retry = true
		}
		r.skipped = append(r.skipped, what+": "+skipText(err))
		return nil
	}
	return fmt.Errorf("%s: %w", what, err)
}

func (r *applyRun) channel(ctx context.Context, sc SharedChannel) error {
	ref := CopyRef{Kind: KindChannel, OriginID: sc.OriginID}
	if r.done[ref] {
		return nil
	}
	in := notify.Channel{Name: sc.Name, Type: sc.Type, Enabled: sc.Enabled, Config: maps.Clone(sc.Config), Secrets: maps.Clone(sc.Secrets)}
	if in.Secrets == nil {
		in.Secrets = map[string]string{}
	}
	if sc.Type == "webpush" && in.Secrets[notify.FleetVAPIDSecret] == "" && r.set.VAPIDPrivate != "" {
		in.Secrets[notify.FleetVAPIDSecret] = r.set.VAPIDPrivate
	}
	cctx := r.commit(ctx, KindChannel, sc.OriginID, sc.Hash)
	var err error
	if cp, ok := r.copies[KindChannel][sc.OriginID]; ok {
		_, err = r.a.o.Notify.UpdateChannel(cctx, fleetActor, cp.LocalID, in, false)
	} else {
		_, err = r.a.o.Notify.CreateChannel(cctx, fleetActor, in, false)
	}
	return r.result(ref, fmt.Sprintf("Channel %q", sc.Name), err)
}

func (r *applyRun) sub(ctx context.Context, ss SharedSub) error {
	ref := CopyRef{Kind: KindSubscription, OriginID: ss.OriginID}
	if r.done[ref] {
		return nil
	}
	ch, ok := r.copies[KindChannel][ss.ChannelOriginID]
	if !ok {
		return nil // its channel was skipped (reported there)
	}
	old, had := r.copies[KindSubscription][ss.OriginID]
	sub, err := r.a.o.Notify.AddSubscription(r.commit(ctx, KindSubscription, ss.OriginID, ss.Hash), fleetActor, ch.LocalID,
		notify.SubscriptionInput{Endpoint: ss.Endpoint, P256DH: ss.P256dh, Auth: ss.Auth, Name: ss.Label})
	if err == nil && had && old.LocalID != sub.ID {
		if chID, ok := r.subChan[old.LocalID]; ok {
			_, derr := r.a.o.Notify.DeleteSubscription(notify.WithFleetApply(ctx), fleetActor, chID, old.LocalID)
			if derr != nil && !errors.Is(derr, hosts.ErrNotFound) {
				err = derr
			}
		}
	}
	if err == nil {
		r.subChan[sub.ID] = ch.LocalID
	}
	return r.result(ref, fmt.Sprintf("Browser %q", ss.Label), err)
}

func (r *applyRun) rule(ctx context.Context, sr SharedRule) error {
	ref := CopyRef{Kind: KindRule, OriginID: sr.OriginID}
	if r.done[ref] {
		return nil
	}
	what := fmt.Sprintf("Rule %q", sr.Name)
	var chans []string
	for _, o := range sr.ChannelOriginIDs {
		if c, ok := r.copies[KindChannel][o]; ok {
			chans = append(chans, c.LocalID)
		}
	}
	var hostIDs, missing []string
	if len(sr.HostKeys) > 0 {
		if r.hostIDs == nil {
			r.hostIDs = map[string]string{}
			if r.a.o.HostIDs != nil {
				m, err := r.a.o.HostIDs(ctx)
				if err != nil {
					return fmt.Errorf("list hosts: %w", err)
				}
				r.hostIDs = m
			}
		}
		for _, k := range sr.HostKeys {
			if id, ok := r.hostIDs[k]; ok {
				hostIDs = append(hostIDs, id)
			} else {
				missing = append(missing, k)
			}
		}
	}
	reason := ""
	switch {
	case len(chans) == 0:
		reason = "none of its channels exists on this instance"
	case len(sr.HostKeys) > 0 && len(hostIDs) == 0:
		reason = "no host " + strings.Join(missing, ", ") + " on this instance"
	}
	cp, had := r.copies[KindRule][sr.OriginID]
	if reason == "" && len(missing) > 0 {
		r.skipped = append(r.skipped, what+": applied without host "+strings.Join(missing, ", ")+" (missing on this instance)")
	}
	if reason == "" && len(chans) < len(sr.ChannelOriginIDs) {
		r.skipped = append(r.skipped, fmt.Sprintf("%s: applied without %d of its channels (not copied to this instance)",
			what, len(sr.ChannelOriginIDs)-len(chans)))
	}
	if reason != "" {
		r.skipped = append(r.skipped, what+": "+reason)
		if had { // an old copy would keep routing with outdated settings
			_, err := r.a.o.Notify.DeleteRule(r.uncommit(ctx, KindRule, sr.OriginID), fleetActor, cp.LocalID, false)
			if err != nil && !errors.Is(err, hosts.ErrNotFound) {
				return fmt.Errorf("%s: %w", what, err)
			}
		}
		return nil
	}
	stored := resolvedRuleHash(sr, hostIDs, chans, len(missing) > 0 || len(chans) < len(sr.ChannelOriginIDs))
	if had && cp.Hash == stored {
		r.done[ref] = true // resolved to the same local rule as before: nothing to write
		return nil
	}
	in := notify.Rule{Name: sr.Name, Enabled: sr.Enabled, EventTypes: slices.Clone(sr.EventTypes), HostIDs: hostIDs,
		ChannelIDs: chans, RepeatMinutes: sr.RepeatMinutes, QuietStart: sr.QuietStart, QuietEnd: sr.QuietEnd}
	cctx := r.commit(ctx, KindRule, sr.OriginID, stored)
	var err error
	if had {
		_, err = r.a.o.Notify.UpdateRule(cctx, fleetActor, cp.LocalID, in, false)
	} else {
		_, err = r.a.o.Notify.CreateRule(cctx, fleetActor, in, false)
	}
	return r.result(ref, what, err)
}

// resolvedRuleHash is the hash stored for a rule copy. A rule without a host filter whose channels all exist
// stores the controller's hash. A rule with a host filter or a reduced channel list stores the controller's hash
// plus the hash of its local host and channel IDs (marked "partial" when something was missing): State then
// differs from the controller's hash, so every reconcile resends the rule and Apply resolves it again (a host
// created or recreated later, a channel copied later). Apply skips the write when the result did not change.
func resolvedRuleHash(sr SharedRule, hostIDs, chans []string, partial bool) string {
	if len(sr.HostKeys) == 0 && !partial {
		return sr.Hash
	}
	mark := "~"
	if partial {
		mark = "~partial~"
	}
	h := slices.Clone(hostIDs)
	slices.Sort(h)
	c := slices.Clone(chans)
	slices.Sort(c)
	return sr.Hash + mark + hashJSON([][]string{h, c})
}

func (r *applyRun) upserts(ctx context.Context) error {
	r.skipped, r.retry = nil, false
	for _, c := range r.set.Channels {
		if err := r.channel(ctx, c); err != nil {
			return err
		}
	}
	for _, s := range r.set.Subs {
		if err := r.sub(ctx, s); err != nil {
			return err
		}
	}
	for _, ru := range r.set.Rules {
		if err := r.rule(ctx, ru); err != nil {
			return err
		}
	}
	return nil
}

func (r *applyRun) delete(ctx context.Context, ref CopyRef) error {
	cp, ok := r.copies[ref.Kind][ref.OriginID]
	if !ok {
		return nil
	}
	dctx := r.uncommit(ctx, ref.Kind, ref.OriginID)
	var err error
	switch ref.Kind {
	case KindRule:
		_, err = r.a.o.Notify.DeleteRule(dctx, fleetActor, cp.LocalID, false)
	case KindSubscription:
		_, err = r.a.o.Notify.DeleteSubscription(dctx, fleetActor, r.subChan[cp.LocalID], cp.LocalID)
	case KindChannel:
		_, err = r.a.o.Notify.DeleteChannel(dctx, fleetActor, cp.LocalID, false)
		if errors.Is(err, notify.ErrInUse) {
			// A local rule uses it: keep it as a normal local channel.
			r.a.o.Log.Info("fleet: a channel the controller deleted stays as a local channel because a local rule uses it", "channel", cp.LocalID)
			err = hosts.ErrNotFound
		}
	}
	if errors.Is(err, hosts.ErrNotFound) {
		if err := r.a.o.Repo.DeleteCopy(ctx, r.a.o.Repo.DB(), ref.Kind, ref.OriginID); err != nil {
			return err
		}
		delete(r.copies[ref.Kind], ref.OriginID)
		return nil
	}
	return err
}

// Apply stores the changed items of set and deletes the copies of del, through the notify service as the system
// actor "fleet" (validation, sealing and audit as for any change). Every item is written in its own transaction
// together with its fleet_copies row, in the order channels, subscriptions, rules, then deletes (rules,
// subscriptions, channels); items that hit a name conflict are tried once more after the deletes. An item the
// instance cannot take (validation, name conflict, rule hosts or channels missing) is skipped and listed by
// State. A retry after an error converges: committed items are not sent again.
func (a *ShareApplier) Apply(ctx context.Context, set ShareSet, del []CopyRef) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	l, err := a.loadLocal(ctx)
	if err != nil {
		return err
	}
	cps, err := a.copies(ctx, l, true)
	if err != nil {
		return err
	}
	r := &applyRun{a: a, set: set, copies: cps, subChan: l.subs, done: map[CopyRef]bool{}}
	if err := r.upserts(ctx); err != nil {
		return err
	}
	for _, kind := range []string{KindRule, KindSubscription, KindChannel} {
		for _, ref := range del {
			if ref.Kind != kind {
				continue
			}
			if err := r.delete(ctx, ref); err != nil {
				return fmt.Errorf("delete %s %s: %w", ref.Kind, ref.OriginID, err)
			}
		}
	}
	if r.retry {
		if err := r.upserts(ctx); err != nil {
			return err
		}
	}
	a.stateMu.Lock()
	a.skipped = r.skipped
	a.stateMu.Unlock()
	return nil
}

// ---- member HTTP handlers (/fleet/shares on the controller connection) ----

func (m *Member) getShares(w http.ResponseWriter, r *http.Request) {
	copies, skipped, err := m.o.Shares.State(r.Context())
	if err != nil {
		m.o.Log.Error("fleet: shared copies", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
		return
	}
	writeJSON(w, sharesState{Copies: copies, Skipped: orEmpty(skipped)})
}

func (m *Member) putShares(w http.ResponseWriter, r *http.Request) {
	var in sharesUpdate
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSharesBody))
	if err == nil {
		err = json.Unmarshal(body, &in)
	}
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "invalid_input", "Invalid shares body.", "")
		return
	}
	m.opMu.Lock() // not during a controller removal
	m.mu.Lock()
	managed := m.mem != nil
	m.mu.Unlock()
	if !managed {
		m.opMu.Unlock()
		writeProblem(w, http.StatusConflict, "fleet_not_managed", "This instance is not managed.", "")
		return
	}
	err = m.o.Shares.Apply(r.Context(), in.Set, in.Delete)
	m.opMu.Unlock()
	if err != nil {
		m.o.Log.Error("fleet: apply shared objects", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
		return
	}
	m.getShares(w, r)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func orEmpty(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}
