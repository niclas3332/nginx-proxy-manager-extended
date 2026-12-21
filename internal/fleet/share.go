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

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/configdoc"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/notify"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

// Kinds of shared objects (fleet_copies.kind).
const (
	KindChannel      = notify.FleetKindChannel
	KindRule         = notify.FleetKindRule
	KindSubscription = notify.FleetKindSubscription

	KindCertificate   = fleetapply.KindCertificate
	KindDNSCredential = fleetapply.KindDNSCredential
	KindAccessList    = fleetapply.KindAccessList
	KindAllowList     = fleetapply.KindAllowList
	KindRules         = fleetapply.KindRules
	KindFleetBlocks   = fleetapply.KindFleetBlocks
	// KindFleetBlock is the copy item of one fleet block (CopyState.Kind; origin ID = the fleet block's ID).
	KindFleetBlock = "fleet_block"
)

// Share modes (fleet_shares.mode).
const (
	ShareNone     = "none"
	ShareAll      = "all"
	ShareSelected = "selected"
)

// SharedWith reports whether the object of kind is shared with the instance. Without a row notification channels,
// the scanner allow list, the blocking rules and the fleet blocks are shared with every instance and everything else
// with none; none shares with nobody, all with every instance, selected with the listed ones.
func SharedWith(s *fleetstore.Share, kind, instanceID string) bool {
	if s == nil {
		return kind == KindChannel || kind == KindAllowList || kind == KindRules || kind == KindFleetBlocks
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

// SharedCert is a certificate of the controller with its private key. The instance stores it as an uploaded
// (custom) certificate, so only the controller renews it.
type SharedCert struct {
	OriginID string `json:"origin_id"`
	Name     string `json:"name"`
	CertPEM  string `json:"cert_pem"`
	KeyPEM   string `json:"key_pem"`
	Hash     string `json:"hash"`
}

// SharedDNS is a DNS credential of the controller with its values.
type SharedDNS struct {
	OriginID string            `json:"origin_id"`
	Name     string            `json:"name"`
	Provider string            `json:"provider"`
	Values   map[string]string `json:"values"`
	Hash     string            `json:"hash"`
}

// SharedACLUser is a basic auth user of a shared access list with its bcrypt hash.
type SharedACLUser struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}

// SharedACLRule is an IP rule of a shared access list.
type SharedACLRule struct {
	Action string `json:"action"`
	CIDR   string `json:"cidr"`
}

// SharedACL is an access list of the controller with the password hashes of its users.
type SharedACL struct {
	OriginID string          `json:"origin_id"`
	Name     string          `json:"name"`
	Satisfy  string          `json:"satisfy"`
	PassAuth bool            `json:"pass_auth"`
	Users    []SharedACLUser `json:"users"`
	Rules    []SharedACLRule `json:"rules"`
	Hash     string          `json:"hash"`
}

// ShareSet is what the controller shares. It holds secrets (channel secrets, push keys, private keys, DNS values,
// password hashes) and travels only inside the fleet SSH connection. VAPIDPrivate is the controller's VAPID private
// key (base64url raw); webpush channel copies sign with it. Allow is the fleet allow list of the scanner and
// ScannerRules the controller's blocking rules (nil = not shared with this instance, or unchanged in an update). Probes
// are the monitors the instance checks for the controller (with their secrets; see probes.go).
type ShareSet struct {
	Channels     []SharedChannel `json:"channels"`
	Rules        []SharedRule    `json:"rules"`
	Subs         []SharedSub     `json:"subs"`
	VAPIDPrivate string          `json:"vapid_private,omitempty"`
	DNS          []SharedDNS     `json:"dns"`
	Certs        []SharedCert    `json:"certs"`
	ACLs         []SharedACL     `json:"acls"`
	Allow        *SharedAllow    `json:"allow,omitempty"`
	// ScannerRules: the JSON key "rules" is taken by the notification rules (Rules).
	ScannerRules *SharedRules  `json:"scanner_rules,omitempty"`
	Probes       []SharedProbe `json:"probes,omitempty"`
	// Blocks are the fleet blocks (non-nil in a snapshot while the fleet_blocks share includes the instance; in an
	// update the changed ones).
	Blocks []SharedBlock `json:"blocks,omitempty"`
}

// CopyState is one copy an instance holds: kind, controller ID and the hash of the copied content. UsedBy lists the
// domains of the local hosts that use a certificate or access list copy (empty for the other kinds). LocalID is the ID
// of the copy on the instance (certificates, DNS credentials, access lists, channels, rules and subscriptions; empty for
// the other kinds and from an older instance), so the controller UI can pick the copy right after sharing.
type CopyState struct {
	Kind     string   `json:"kind"`
	OriginID string   `json:"origin_id"`
	Hash     string   `json:"hash"`
	UsedBy   []string `json:"used_by,omitempty"`
	LocalID  string   `json:"local_id,omitempty"`
}

// CopyRef names a copy to delete.
type CopyRef struct {
	Kind     string `json:"kind"`
	OriginID string `json:"origin_id"`
}

// sharesState is the answer of GET and PUT /fleet/shares. ProbesAllowed says whether the instance takes uptime probes
// (the fleet token holds uptime:write on all resources); an instance without the field (older npme) takes none.
// BlocksAllowed says the same of the fleet blocks (scanner:write on all resources).
type sharesState struct {
	Copies        []CopyState `json:"copies"`
	Skipped       []string    `json:"skipped"`
	ProbesAllowed *bool       `json:"probes_allowed,omitempty"`
	BlocksAllowed *bool       `json:"blocks_allowed,omitempty"`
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
func (c SharedCert) hash(key []byte) string    { c.Hash = ""; return hashKeyed(key, c) }
func (d SharedDNS) hash(key []byte) string     { d.Hash = ""; return hashKeyed(key, d) }
func (a SharedACL) hash(key []byte) string     { a.Hash = ""; return hashKeyed(key, a) }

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
	rows, err := shareRows(ctx, s.shares)
	if err != nil {
		return ShareSet{}, err
	}
	return s.build(ctx, instanceID, rows[KindChannel])
}

// shareRows returns the share choices by kind and object ID (none without a repo).
func shareRows(ctx context.Context, repo *fleetstore.Repo) (map[string]map[string]*fleetstore.Share, error) {
	out := map[string]map[string]*fleetstore.Share{}
	if repo == nil {
		return out, nil
	}
	list, err := repo.ListShares(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if out[list[i].Kind] == nil {
			out[list[i].Kind] = map[string]*fleetstore.Share{}
		}
		out[list[i].Kind][list[i].ObjectID] = &list[i]
	}
	return out, nil
}

// build returns the channels, subscriptions and rules shared with the instance; rows are the share choices of the
// channels by ID.
func (s notifySource) build(ctx context.Context, instanceID string, rows map[string]*fleetstore.Share) (ShareSet, error) {
	fs, err := s.n.FleetShare(ctx)
	if err != nil {
		return ShareSet{}, err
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

// ShareSourceOptions configures NewShareSource.
type ShareSourceOptions struct {
	Notify *notify.Service // required
	Certs  *certs.Service  // nil: no certificates or DNS credentials are shared
	Proxy  *proxy.Service  // nil: no access lists are shared
	Uptime *uptime.Service // nil: no monitor is checked from the instances
	// Repo holds the share choices (nil: every notification channel to every instance, nothing else).
	Repo *fleetstore.Repo
	// HostKeys turns host IDs into host keys (see HostKeysFunc); required.
	HostKeys func(ctx context.Context, ids []string) ([]string, error)
	Identity ssh.Signer // required: the item hashes are keyed with a key derived from it
	// Rules returns the controller's own blocking rules (scanner Settings().Rules()); nil = the rules are not shared.
	Rules func() scanner.Rules
	Log   *slog.Logger
}

type shareSource struct {
	notify notifySource
	certs  *certs.Service
	proxy  *proxy.Service
	uptime *uptime.Service
	rules  func() scanner.Rules
	log    *slog.Logger

	mu          sync.Mutex
	unshareable map[string]bool // certificates logged as no longer shareable
}

// NewShareSource shares the notification objects like NewNotifyShareSource plus the certificates, DNS credentials
// and access lists whose share choice includes the instance (with their private keys, values and password hashes).
// A certificate without a PEM yet is left out; a shared certificate that can no longer be shared (CertShareable) is
// left out and logged once. It panics when Notify, HostKeys or Identity is nil (a wiring error).
func NewShareSource(o ShareSourceOptions) ShareSource {
	n, _ := NewNotifyShareSource(o.Notify, o.HostKeys, o.Identity, o.Repo).(notifySource)
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &shareSource{notify: n, certs: o.Certs, proxy: o.Proxy, uptime: o.Uptime, rules: o.Rules, log: o.Log, unshareable: map[string]bool{}}
}

// CertShareable reports whether the certificate may be shared: uploaded (custom), or ACME with the DNS-01 challenge.
// An HTTP-01 renewal on the controller fails for domains that point to another instance.
func CertShareable(c certs.Certificate) bool {
	return c.Source == certs.SourceCustom || (c.Source == certs.SourceACME && c.Challenge == certs.ChallengeDNS)
}

func (s *shareSource) Snapshot(ctx context.Context, instanceID string) (ShareSet, error) {
	rows, err := shareRows(ctx, s.notify.shares)
	if err != nil {
		return ShareSet{}, err
	}
	set, err := s.notify.build(ctx, instanceID, rows[KindChannel])
	if err != nil {
		return ShareSet{}, err
	}
	if s.certs != nil {
		if set.DNS, err = s.dns(ctx, instanceID, rows[KindDNSCredential]); err != nil {
			return ShareSet{}, err
		}
		if set.Certs, err = s.certificates(ctx, instanceID, rows[KindCertificate]); err != nil {
			return ShareSet{}, err
		}
	}
	if s.proxy != nil {
		if set.ACLs, err = s.accessLists(ctx, instanceID, rows[KindAccessList]); err != nil {
			return ShareSet{}, err
		}
	}
	if set.Allow, err = s.allow(ctx, instanceID, rows[KindAllowList]); err != nil {
		return ShareSet{}, err
	}
	set.ScannerRules = s.scannerRules(instanceID, rows[KindRules])
	if set.Blocks, err = s.fleetBlocks(ctx, instanceID, rows[KindFleetBlocks]); err != nil {
		return ShareSet{}, err
	}
	if set.Probes, err = s.probes(ctx, instanceID); err != nil {
		return ShareSet{}, err
	}
	s.pruneRows(ctx, rows)
	return set, nil
}

// pruneRows deletes the share rows whose object is gone. The REST delete removes the row with its object; this
// catches the rest. rows were read before the objects are listed here, so an object created meanwhile has no row in
// rows and is never pruned. Errors are only logged.
func (s *shareSource) pruneRows(ctx context.Context, rows map[string]map[string]*fleetstore.Share) {
	for kind, m := range rows {
		if len(m) == 0 {
			continue
		}
		ids := map[string]bool{}
		var err error
		switch {
		case kind == KindChannel:
			var list []notify.Channel
			if list, err = s.notify.n.ListChannels(ctx); err == nil {
				for _, c := range list {
					ids[c.ID] = true
				}
			}
		case kind == KindDNSCredential && s.certs != nil:
			var list []certs.DNSCredential
			if list, err = s.certs.ListDNSCredentials(ctx); err == nil {
				for _, d := range list {
					ids[d.ID] = true
				}
			}
		case kind == KindCertificate && s.certs != nil:
			var list []certs.Certificate
			if list, err = s.certs.ListCertificates(ctx); err == nil {
				for _, c := range list {
					ids[c.ID] = true
				}
			}
		case kind == KindAccessList && s.proxy != nil:
			var list []hosts.AccessList
			if list, err = s.proxy.ListAccessLists(ctx); err == nil {
				for _, a := range list {
					ids[a.ID] = true
				}
			}
		default:
			continue // kind not shared by this source
		}
		if err != nil {
			s.log.Warn("fleet: list objects to prune share choices", "kind", kind, "error", err)
			continue
		}
		for id := range m {
			if ids[id] {
				continue
			}
			if err := s.notify.shares.DeleteShare(ctx, kind, id); err != nil {
				s.log.Warn("fleet: remove the share choice of a deleted object", "kind", kind, "error", err)
			}
		}
	}
}

func (s *shareSource) dns(ctx context.Context, instanceID string, rows map[string]*fleetstore.Share) ([]SharedDNS, error) {
	list, err := s.certs.ListDNSCredentials(ctx)
	if err != nil {
		return nil, err
	}
	var out []SharedDNS
	for _, d := range list {
		if !SharedWith(rows[d.ID], KindDNSCredential, instanceID) {
			continue
		}
		values, err := s.certs.DNSCredentialValues(ctx, d.ID)
		if errors.Is(err, hosts.ErrNotFound) {
			continue // deleted meanwhile
		}
		if err != nil {
			return nil, err
		}
		sd := SharedDNS{OriginID: d.ID, Name: d.Name, Provider: d.Provider, Values: values}
		sd.Hash = sd.hash(s.notify.hashKey)
		out = append(out, sd)
	}
	return out, nil
}

func (s *shareSource) certificates(ctx context.Context, instanceID string, rows map[string]*fleetstore.Share) ([]SharedCert, error) {
	list, err := s.certs.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	var out []SharedCert
	for _, c := range list {
		if !SharedWith(rows[c.ID], KindCertificate, instanceID) {
			continue
		}
		if !s.shareable(c) || !c.Ready() {
			continue
		}
		key, err := s.certs.CertificateKeyPEM(ctx, c.ID)
		if errors.Is(err, hosts.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if key == "" {
			continue
		}
		sc := SharedCert{OriginID: c.ID, Name: c.Name, CertPEM: c.CertPEM, KeyPEM: key}
		sc.Hash = sc.hash(s.notify.hashKey)
		out = append(out, sc)
	}
	return out, nil
}

// shareable reports CertShareable(c) and logs a shared certificate that is not shareable once (until it is again).
func (s *shareSource) shareable(c certs.Certificate) bool {
	ok := CertShareable(c)
	s.mu.Lock()
	logged := s.unshareable[c.ID]
	if ok {
		delete(s.unshareable, c.ID)
	} else {
		s.unshareable[c.ID] = true
	}
	s.mu.Unlock()
	if !ok && !logged {
		s.log.Warn("fleet: a shared certificate can no longer be shared (only DNS-01 or uploaded certificates); its copies are removed",
			"certificate", c.Name, "id", c.ID)
	}
	return ok
}

func (s *shareSource) accessLists(ctx context.Context, instanceID string, rows map[string]*fleetstore.Share) ([]SharedACL, error) {
	list, err := s.proxy.ListAccessLists(ctx)
	if err != nil {
		return nil, err
	}
	var out []SharedACL
	for _, al := range list {
		if !SharedWith(rows[al.ID], KindAccessList, instanceID) {
			continue
		}
		hashes, err := s.proxy.AccessListHashes(ctx, al.ID)
		if errors.Is(err, hosts.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sa := SharedACL{OriginID: al.ID, Name: al.Name, Satisfy: al.Satisfy, PassAuth: al.PassAuth,
			Users: []SharedACLUser{}, Rules: []SharedACLRule{}}
		for _, u := range al.Users {
			sa.Users = append(sa.Users, SharedACLUser{Username: u.Username, PasswordHash: hashes[u.Username]})
		}
		for _, r := range al.Rules {
			sa.Rules = append(sa.Rules, SharedACLRule{Action: r.Action, CIDR: r.CIDR})
		}
		sa.Hash = sa.hash(s.notify.hashKey)
		out = append(out, sa)
	}
	return out, nil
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
	for _, d := range set.DNS {
		if differs(KindDNSCredential, d.OriginID, d.Hash) {
			out.DNS = append(out.DNS, d)
		}
	}
	for _, c := range set.Certs {
		if differs(KindCertificate, c.OriginID, c.Hash) {
			out.Certs = append(out.Certs, c)
		}
	}
	for _, a := range set.ACLs {
		if differs(KindAccessList, a.OriginID, a.Hash) {
			out.ACLs = append(out.ACLs, a)
		}
	}
	if set.Allow != nil && differs(KindAllowList, AllowListObject, set.Allow.Hash) {
		out.Allow = set.Allow
	}
	if set.ScannerRules != nil && differs(KindRules, RulesObject, set.ScannerRules.Hash) {
		out.ScannerRules = set.ScannerRules
	}
	for _, p := range set.Probes {
		if differs(KindProbe, p.OriginID, p.Hash) {
			out.Probes = append(out.Probes, p)
		}
	}
	// the fleet blocks marker (an instance that takes fleet blocks reports it) is never deleted
	want[CopyRef{Kind: KindFleetBlocks, OriginID: FleetBlocksObject}] = true
	for _, b := range set.Blocks {
		if differs(KindFleetBlock, b.ID, b.Hash) {
			out.Blocks = append(out.Blocks, b)
		}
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
	if err := c.sharesCall(ctx, instanceID, http.MethodGet, nil, &state, true); err != nil {
		return err
	}
	probes := set.Probes
	if !probesAllowed(state) {
		set.Probes = nil // no definitions (and no secrets) for an instance that does not take them; held ones go
	}
	keepBlocks := !blocksAllowed(state)
	if keepBlocks {
		// no fleet blocks for an instance that does not take them; it releases what it holds itself (a deletion here
		// would release the copies of an instance whose rights could not be read)
		set.Blocks = nil
	}
	changed, del := diffShares(set, state.Copies)
	if keepBlocks {
		del = slices.DeleteFunc(del, func(r CopyRef) bool { return r.Kind == KindFleetBlock })
	}
	if len(changed.Channels)+len(changed.Subs)+len(changed.Rules)+len(changed.DNS)+len(changed.Certs)+len(changed.ACLs)+
		len(changed.Probes)+len(changed.Blocks)+len(del) > 0 || changed.Allow != nil || changed.ScannerRules != nil {
		body, err := json.Marshal(sharesUpdate{Set: changed, Delete: del})
		if err != nil {
			return err
		}
		if len(body) > maxSharesBody {
			return fmt.Errorf("the shared objects are too large to send (%d MiB, at most %d MiB)", len(body)>>20, maxSharesBody>>20)
		}
		if err := c.sharesCall(ctx, instanceID, http.MethodPut, body, &state, false); err != nil {
			return err
		}
	}
	c.mu.Lock()
	w.skipped = slices.Clone(state.Skipped)
	w.copies = cloneCopies(state.Copies)
	w.copiesKnown = true
	w.probeSkips = probeSkips(probes, state)
	held := w.heldBlocks
	w.heldBlocks = nil
	c.mu.Unlock()
	c.releaseHeldBlocks(ctx, held, instanceID)
	return nil
}

func cloneCopies(in []CopyState) []CopyState {
	out := make([]CopyState, len(in))
	for i, c := range in {
		c.UsedBy = slices.Clone(c.UsedBy)
		out[i] = c
	}
	return out
}

// CopyStates returns the copies the instance reported at its last reconcile, with the domains of the hosts that use
// them there. ok is false when the instance is unknown or has not reported since the controller started (its state
// is unknown). The list is kept while the instance is offline.
func (c *Controller) CopyStates(instanceID string) ([]CopyState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.workers[instanceID]
	if w == nil || !w.copiesKnown {
		return nil, false
	}
	return cloneCopies(w.copies), true
}

// sharesCall calls /fleet/shares on the instance; sync marks the GET of a reconcile (headerSync).
func (c *Controller) sharesCall(ctx context.Context, id, method string, body []byte, out *sharesState, sync bool) error {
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
	if sync {
		req.Header.Set(headerSync, "1")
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
	Certs  *certs.Service // nil: certificate and DNS credential copies are not handled
	Proxy  *proxy.Service // nil: access list copies are not handled (and no host uses a copy)
	// HostIDs maps host keys (HostKeyOf) to the IDs of the local hosts (see HostIDsFunc); nil = no hosts.
	HostIDs func(ctx context.Context) (map[string]string, error)
	// Allow gets the entries, hostnames and automatic addresses of the allow list copy after every change (all nil when
	// the copy is gone); the server sets scanner.SetSharedAllow, SetSharedHosts and SetFleetAuto (with the controller
	// address). nil = none.
	Allow func(cidrs, hosts, auto []string)
	// Rules gets the blocking rules copy (validated) and the name of the controller that shares it after every change
	// (nil, "" when the copy is gone); the server sets scanner.SetFleetRulesFrom. nil = none.
	Rules func(r *scanner.Rules, controller string)
	// CheckRules refuses a blocking rules copy this instance cannot use (scanner.CheckFleetRules: more distinct request
	// rates than nginx allows); the held copy stays. nil = no check.
	CheckRules func(r scanner.Rules) error
	// ClearRuleOverrides deletes this instance's rule overrides when the fleet ends (scanner.ClearRuleOverrides).
	// nil = none.
	ClearRuleOverrides func(ctx context.Context) error
	// Probes gets the monitor definitions the instance checks for the controller (the uptime remote runner); nil = the
	// instance checks nothing for the controller.
	Probes ProbeTarget
	// Blocks applies the fleet block copies (the scanner); nil = the instance takes no fleet blocks.
	Blocks FleetBlockTarget
	// CanProbe reports whether the fleet token holds uptime:write on all resources; nil = NewMember sets it.
	// A read error (not an invalid token) keeps the last decision.
	CanProbe func(ctx context.Context) (bool, error)
	Log      *slog.Logger
}

// ShareApplier keeps the copies of the controller's notification channels, rules, push subscriptions,
// certificates, DNS credentials and access lists on a managed instance. Copies are normal objects of their services;
// only fleet_copies links them to the controller.
type ShareApplier struct {
	o  ShareApplierOptions
	mu sync.Mutex // one State or Apply at a time

	stateMu  sync.Mutex
	selfName func(ctx context.Context) string
	selfID   func() string
	ctrlName func() string
	skipped  []string // of the last Apply

	allowMu   sync.Mutex
	allowCopy *allowCopyDoc // the allow list copy in memory (Member.Load reads it); nil = none
	canAllow  func(ctx context.Context) (bool, error)
	// the last decision of canAllow (kept while the rights cannot be read)
	allowOK, allowKnown bool

	rulesMu   sync.Mutex
	rulesCopy *rulesCopyDoc // the blocking rules copy in memory (Member.Load reads it); nil = none

	blockMu  sync.Mutex
	canBlock func(ctx context.Context) (bool, error)
	// the last decision of canBlock (kept while the rights cannot be read)
	blockOK, blockKnown bool

	probeMu  sync.Mutex
	probes   map[string]probeCopy // monitor ID → the probe definition (memory only: it holds secrets)
	canProbe func(ctx context.Context) (bool, error)
	// the last decision of canProbe (kept while the rights cannot be read)
	rightOK, rightKnown bool
}

var fleetActor = proxy.Actor{Principal: systemActor, IP: "fleet"}

// NewShareApplier returns a ShareApplier and sets the push link path of copied webpush channels on o.Notify.
func NewShareApplier(o ShareApplierOptions) *ShareApplier {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	a := &ShareApplier{o: o, probes: map[string]probeCopy{}, canProbe: o.CanProbe}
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

// IsManaged reports whether the object is a copy of the controller (SetManagedCheck of the notify, certs and proxy
// services). It reads only fleet_copies, so it may run while the certs service holds its mutex. A read error counts
// as managed, so a copy is never changed by mistake.
func (a *ShareApplier) IsManaged(ctx context.Context, kind, id string) bool {
	_, ok, err := a.o.Repo.CopyByLocal(ctx, kind, id)
	if err != nil {
		a.o.Log.Warn("fleet: read shared copy", "kind", kind, "error", err)
		return true
	}
	return ok
}

// kinds are the kinds of copies this applier handles.
func (a *ShareApplier) kinds() []string {
	out := []string{KindChannel, KindSubscription, KindRule}
	if a.o.Certs != nil {
		out = append(out, KindDNSCredential, KindCertificate)
	}
	if a.o.Proxy != nil {
		out = append(out, KindAccessList)
	}
	return out
}

// local is what exists locally: channel IDs, rule IDs, subscription ID → channel ID, certificate ID → name, DNS
// credential and access list IDs, and the hosts (by first domain) using a certificate or access list.
type local struct {
	chans, rules map[string]bool
	subs         map[string]string
	certs        map[string]string
	dns, acls    map[string]string              // ID → name
	usedBy       map[string]map[string][]string // kind → local ID → domains
}

func (a *ShareApplier) loadLocal(ctx context.Context) (local, error) {
	l := local{chans: map[string]bool{}, rules: map[string]bool{}, subs: map[string]string{}, certs: map[string]string{},
		dns: map[string]string{}, acls: map[string]string{}, usedBy: map[string]map[string][]string{KindCertificate: {}, KindAccessList: {}}}
	if err := a.loadOthers(ctx, &l); err != nil {
		return local{}, err
	}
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

// loadOthers reads the certificates, DNS credentials, access lists and hosts.
func (a *ShareApplier) loadOthers(ctx context.Context, l *local) error {
	if a.o.Certs != nil {
		cl, err := a.o.Certs.ListCertificates(ctx)
		if err != nil {
			return err
		}
		for _, c := range cl {
			l.certs[c.ID] = c.Name
		}
		dl, err := a.o.Certs.ListDNSCredentials(ctx)
		if err != nil {
			return err
		}
		for _, d := range dl {
			l.dns[d.ID] = d.Name
		}
	}
	if a.o.Proxy == nil {
		return nil
	}
	al, err := a.o.Proxy.ListAccessLists(ctx)
	if err != nil {
		return err
	}
	for _, x := range al {
		l.acls[x.ID] = x.Name
	}
	hs, err := a.o.Proxy.ListHosts(ctx)
	if err != nil {
		return err
	}
	for _, h := range hs {
		label := h.Name
		if len(h.Domains) > 0 {
			label = h.Domains[0]
		}
		if h.CertificateID != "" {
			l.usedBy[KindCertificate][h.CertificateID] = append(l.usedBy[KindCertificate][h.CertificateID], label)
		}
		if h.AccessListID != "" {
			l.usedBy[KindAccessList][h.AccessListID] = append(l.usedBy[KindAccessList][h.AccessListID], label)
		}
	}
	return nil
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
	case KindCertificate:
		_, ok := l.certs[id]
		return ok
	case KindDNSCredential:
		_, ok := l.dns[id]
		return ok
	case KindAccessList:
		_, ok := l.acls[id]
		return ok
	}
	return false
}

// used returns the sorted domains of the hosts using the local object (nil for kinds hosts do not use).
func (l local) used(kind, id string) []string {
	d := slices.Clone(l.usedBy[kind][id])
	slices.Sort(d)
	return slices.Compact(d)
}

// copies returns the copies per kind and origin ID whose local object exists. With prune, rows whose object is
// gone (an expired push subscription, a channel deleted with its subscriptions) are deleted.
func (a *ShareApplier) copies(ctx context.Context, l local, prune bool) (map[string]map[string]fleetstore.Copy, error) {
	out := map[string]map[string]fleetstore.Copy{}
	for _, kind := range a.kinds() {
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
	for _, kind := range a.kinds() {
		for _, c := range m[kind] {
			out = append(out, CopyState{Kind: kind, OriginID: c.OriginID, Hash: c.Hash, UsedBy: l.used(kind, c.LocalID), LocalID: c.LocalID})
		}
	}
	if cp, ok, err := a.readAllowCopy(ctx); err != nil {
		return nil, nil, err
	} else if ok {
		out = append(out, CopyState{Kind: KindAllowList, OriginID: AllowListObject, Hash: cp.Hash})
	}
	if cp, ok, err := a.readRulesCopy(ctx); err != nil {
		return nil, nil, err
	} else if ok {
		out = append(out, CopyState{Kind: KindRules, OriginID: RulesObject, Hash: cp.Hash})
	}
	out = append(out, a.probeStates()...)
	out = append(out, a.blockStates()...)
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

// skippable errors are about the item (validation, a name used by a local object, nginx rejecting it, a busy or
// refused DNS provider check), not about the instance.
func skippable(err error) bool {
	return errors.Is(err, hosts.ErrInvalid) || errors.Is(err, hosts.ErrNameTaken) || errors.Is(err, notify.ErrInvalidTemplate) ||
		errors.Is(err, notify.ErrInUse) || errors.Is(err, notify.ErrSubscriptionLocal) || nginxRejected(err) ||
		errors.Is(err, certs.ErrCredentialsInvalid) || errors.Is(err, certs.ErrIssuanceBusy)
}

// nginxRejected: nginx on this instance did not accept the config with the item; nothing was saved.
func nginxRejected(err error) bool {
	_, test := errors.AsType[*nginx.TestError](err)
	_, render := errors.AsType[*nginx.RenderError](err)
	return errors.Is(err, certs.ErrNginxRejected) || test || render
}

// skipText is the text of a skipped item. It never holds nginx output (it can quote snippets) or a secret: DNS
// provider errors are scrubbed of the values by the certs service.
func skipText(err error) string {
	switch {
	case errors.Is(err, hosts.ErrNameTaken):
		return "the name is used by a local object"
	case nginxRejected(err):
		return "nginx on this instance rejected it (see the instance log)"
	}
	return cut(err.Error(), 200)
}

// committed reports whether a write of a certificate, DNS credential or access list was saved: no error, or only the
// nginx reload after the commit failed.
func committed(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, certs.ErrNginxRejected) {
		return false
	}
	return errors.Is(err, certs.ErrReloadFailed) || errors.Is(err, proxy.ErrActivateFailed)
}

// applyRun is the state of one Apply.
type applyRun struct {
	a       *ShareApplier
	set     ShareSet
	l       local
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
		if nginxRejected(err) {
			r.a.o.Log.Warn("fleet: nginx rejected a shared object", "kind", ref.Kind, "error", err)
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

// rowCommit returns a ctx for the certs and proxy services whose write also stores the copy row (ref, hash) in the
// same transaction; *localID gets the ID of the written object.
func (r *applyRun) rowCommit(ctx context.Context, ref CopyRef, hash string, localID *string) context.Context {
	return fleetapply.WithCommit(ctx, func(ctx context.Context, tx *sql.Tx, id string) error {
		*localID = id
		return r.a.o.Repo.PutCopy(ctx, tx, fleetstore.Copy{Kind: ref.Kind, LocalID: id, OriginID: ref.OriginID, Hash: hash})
	})
}

// stored handles the result of a write of a certificate, DNS credential or access list copy: a committed write (also
// one whose nginx reload failed afterwards) records the copy; anything else goes to result.
func (r *applyRun) stored(ref CopyRef, localID, hash, what string, err error) error {
	if localID == "" || !committed(err) {
		if err == nil {
			err = errors.New("the copy was not stored")
		}
		return r.result(ref, what, err)
	}
	r.copies[ref.Kind][ref.OriginID] = fleetstore.Copy{Kind: ref.Kind, LocalID: localID, OriginID: ref.OriginID, Hash: hash}
	r.done[ref] = true
	if err != nil {
		r.a.o.Log.Warn("fleet: a shared object was saved, but nginx did not load it", "kind", ref.Kind, "error", err)
		r.skipped = append(r.skipped, what+": saved, but nginx on this instance was not reloaded (see the instance log)")
	}
	return nil
}

func (r *applyRun) dns(ctx context.Context, sd SharedDNS) error {
	ref := CopyRef{Kind: KindDNSCredential, OriginID: sd.OriginID}
	if r.done[ref] || r.a.o.Certs == nil {
		return nil
	}
	what := fmt.Sprintf("DNS credential %q", sd.Name)
	cp, had := r.copies[ref.Kind][ref.OriginID]
	name, hash := sd.Name, sd.Hash
	if had {
		// like certificates: a rename to a name used locally must not stop content updates
		if cur := r.a.keepName(r.l.dns, cp.LocalID, sd.Name); cur != "" {
			name, hash = cur, sd.Hash+"~kept-name"
			r.skipped = append(r.skipped, fmt.Sprintf("%s: keeps the name %q here (the name is used by a local object)", what, cur))
			if cp.Hash == hash {
				r.done[ref] = true
				return nil
			}
		}
	}
	in := certs.DNSCredential{Name: name, Provider: sd.Provider, Values: maps.Clone(sd.Values)}
	var localID string
	cctx := r.rowCommit(ctx, ref, hash, &localID)
	var err error
	if had {
		_, err = r.a.o.Certs.UpdateDNSCredential(cctx, fleetActor, cp.LocalID, in, false)
	} else {
		_, err = r.a.o.Certs.CreateDNSCredential(cctx, fleetActor, in, false)
	}
	return r.stored(ref, localID, hash, what, err)
}

func (r *applyRun) cert(ctx context.Context, sc SharedCert) error {
	ref := CopyRef{Kind: KindCertificate, OriginID: sc.OriginID}
	if r.done[ref] || r.a.o.Certs == nil {
		return nil
	}
	what := fmt.Sprintf("Certificate %q", sc.Name)
	cp, had := r.copies[ref.Kind][ref.OriginID]
	// Certificate names are not unique in the database, so the applier checks them: a new copy whose name a local
	// certificate has is skipped, so the two cannot be confused. An existing copy is always updated (a renewal must
	// never be blocked, hosts serve it); when its new name is taken locally it keeps its current name and stores a
	// marked hash, so every reconcile resends it and the rename is tried again (nothing is written while the
	// certificate itself is unchanged).
	name, hash := sc.Name, sc.Hash
	if had {
		if cur := r.l.certs[cp.LocalID]; sc.Name != cur && r.localCertNamed(sc.Name) {
			name, hash = cur, sc.Hash+"~kept-name"
			r.skipped = append(r.skipped, fmt.Sprintf("%s: keeps the name %q here (the name is used by a local object)", what, cur))
			if cp.Hash == hash {
				r.done[ref] = true
				return nil
			}
		}
	} else if r.localCertNamed(sc.Name) {
		r.skipped = append(r.skipped, what+": "+skipText(hosts.ErrNameTaken))
		return nil
	}
	in := certs.Certificate{Name: name, Source: certs.SourceCustom, CertPEM: sc.CertPEM, KeyPEM: sc.KeyPEM}
	var localID string
	cctx := r.rowCommit(ctx, ref, hash, &localID)
	var err error
	if had {
		_, err = r.a.o.Certs.UpdateCertificate(cctx, fleetActor, cp.LocalID, in, false)
	} else {
		_, err = r.a.o.Certs.CreateCertificate(cctx, fleetActor, in, false)
	}
	return r.stored(ref, localID, hash, what, err)
}

// keepName returns the current local name of the copy localID when its new name is used by another local object
// (empty when the name is free or unchanged).
func (a *ShareApplier) keepName(names map[string]string, localID, name string) string {
	cur := names[localID]
	if cur == name {
		return ""
	}
	for id, n := range names {
		if id != localID && n == name {
			return cur
		}
	}
	return ""
}

// localCertNamed reports whether a certificate named name exists that is not a certificate copy.
func (r *applyRun) localCertNamed(name string) bool {
	copied := map[string]bool{}
	for _, c := range r.copies[KindCertificate] {
		copied[c.LocalID] = true
	}
	for id, n := range r.l.certs {
		if n == name && !copied[id] {
			return true
		}
	}
	return false
}

func (r *applyRun) acl(ctx context.Context, sa SharedACL) error {
	ref := CopyRef{Kind: KindAccessList, OriginID: sa.OriginID}
	if r.done[ref] || r.a.o.Proxy == nil {
		return nil
	}
	what := fmt.Sprintf("Access list %q", sa.Name)
	cp, had := r.copies[ref.Kind][ref.OriginID]
	name, hash := sa.Name, sa.Hash
	if had {
		if cur := r.a.keepName(r.l.acls, cp.LocalID, sa.Name); cur != "" {
			name, hash = cur, sa.Hash+"~kept-name"
			r.skipped = append(r.skipped, fmt.Sprintf("%s: keeps the name %q here (the name is used by a local object)", what, cur))
			if cp.Hash == hash {
				r.done[ref] = true
				return nil
			}
		}
	}
	al := hosts.AccessList{Name: name, Satisfy: sa.Satisfy, PassAuth: sa.PassAuth}
	for _, u := range sa.Users {
		al.Users = append(al.Users, hosts.BasicUser{Username: u.Username, PasswordHash: u.PasswordHash})
	}
	for _, x := range sa.Rules {
		al.Rules = append(al.Rules, hosts.IPRule{Action: x.Action, CIDR: x.CIDR})
	}
	// The import path keeps the bcrypt hashes (KeepHashes); its Pre step stores the copy row in the same transaction.
	b := proxy.Batch{KeepHashes: true}
	if had {
		al.ID = cp.LocalID
		b.Update.AccessLists = []hosts.AccessList{al}
	} else {
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		al.ID = id.String()
		b.AccessLists = []hosts.AccessList{al}
	}
	b.Pre = func(ctx context.Context, tx *sql.Tx) error {
		return r.a.o.Repo.PutCopy(ctx, tx, fleetstore.Copy{Kind: ref.Kind, LocalID: al.ID, OriginID: ref.OriginID, Hash: hash})
	}
	_, err := r.a.o.Proxy.ImportBatch(fleetapply.WithApply(ctx), fleetActor, b, false)
	return r.stored(ref, al.ID, hash, what, err)
}

func (r *applyRun) upserts(ctx context.Context) error {
	r.skipped, r.retry = nil, false
	for _, d := range r.set.DNS {
		if err := r.dns(ctx, d); err != nil {
			return err
		}
	}
	for _, c := range r.set.Certs {
		if err := r.cert(ctx, c); err != nil {
			return err
		}
	}
	for _, x := range r.set.ACLs {
		if err := r.acl(ctx, x); err != nil {
			return err
		}
	}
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
	switch ref.Kind {
	case KindCertificate, KindDNSCredential, KindAccessList:
		return r.deleteOther(ctx, ref, cp)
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

// deleteOther deletes a certificate, DNS credential or access list copy together with its copy row. A copy that a
// local host (or a local certificate, for a DNS credential) uses stays as a normal local object.
func (r *applyRun) deleteOther(ctx context.Context, ref CopyRef, cp fleetstore.Copy) error {
	dctx := fleetapply.WithCommit(ctx, func(ctx context.Context, tx *sql.Tx, _ string) error {
		return r.a.o.Repo.DeleteCopy(ctx, tx, ref.Kind, ref.OriginID)
	})
	var err error
	switch ref.Kind {
	case KindCertificate:
		if r.a.o.Certs == nil {
			return nil
		}
		_, err = r.a.o.Certs.DeleteCertificate(dctx, fleetActor, cp.LocalID, false)
	case KindDNSCredential:
		if r.a.o.Certs == nil {
			return nil
		}
		_, err = r.a.o.Certs.DeleteDNSCredential(dctx, fleetActor, cp.LocalID, false)
	case KindAccessList:
		if r.a.o.Proxy == nil {
			return nil
		}
		_, err = r.a.o.Proxy.DeleteAccessList(dctx, fleetActor, cp.LocalID, false)
	}
	if errors.Is(err, certs.ErrInUse) || errors.Is(err, hosts.ErrInUse) {
		r.a.o.Log.Info("fleet: an object the controller no longer shares stays as a local object because this instance uses it",
			"kind", ref.Kind, "id", cp.LocalID)
		err = hosts.ErrNotFound
	}
	switch {
	case errors.Is(err, hosts.ErrNotFound):
		if err := r.a.o.Repo.DeleteCopy(ctx, r.a.o.Repo.DB(), ref.Kind, ref.OriginID); err != nil {
			return err
		}
	case committed(err):
		if err != nil {
			r.a.o.Log.Warn("fleet: a shared object was deleted, but nginx did not reload", "kind", ref.Kind, "error", err)
		}
	case nginxRejected(err):
		// the copy stays; later deletes still run, and the next reconcile tries again
		r.a.o.Log.Warn("fleet: nginx rejected the delete of a shared object", "kind", ref.Kind, "error", err)
		r.skipped = append(r.skipped, fmt.Sprintf("Delete of a shared %s: %s", strings.ReplaceAll(ref.Kind, "_", " "), skipText(err)))
		return nil
	default:
		return err
	}
	delete(r.copies[ref.Kind], ref.OriginID)
	return nil
}

// Apply stores the changed items of set and deletes the copies of del, through the notify, certs and proxy services
// as the system actor "fleet" (validation, sealing, nginx test and audit as for any change). Every item is written in
// its own transaction together with its fleet_copies row, in the order DNS credentials, certificates (as uploaded
// certificates), access lists (keeping the password hashes), channels, subscriptions, rules, then deletes (rules,
// subscriptions, channels, access lists, certificates, DNS credentials); items that hit a name conflict are tried
// once more after the deletes. An item the instance cannot take (validation, name conflict, nginx rejecting it, rule
// hosts or channels missing) is skipped and listed by State. A retry after an error converges: committed items are
// not sent again. The allow list copy has no fleet_copies row: it is stored in kv fleet.allow_list_copy (an invalid
// list is skipped and the old copy stays) and handed to ShareApplierOptions.Allow. The blocking rules copy likewise
// lives in kv fleet.rules_copy and goes to ShareApplierOptions.Rules.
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
	r := &applyRun{a: a, set: set, l: l, copies: cps, subChan: l.subs, done: map[CopyRef]bool{}}
	a.deleteProbes(del) // probes go first and come last: they never use the other objects
	if err := r.upserts(ctx); err != nil {
		return err
	}
	for _, ref := range del {
		if ref.Kind == KindAllowList {
			if err := a.deleteAllow(ctx); err != nil {
				return fmt.Errorf("delete the allow list copy: %w", err)
			}
		}
		if ref.Kind == KindRules {
			if err := a.deleteRules(ctx); err != nil {
				return fmt.Errorf("delete the blocking rules copy: %w", err)
			}
		}
	}
	for _, kind := range []string{KindRule, KindSubscription, KindChannel, KindAccessList, KindCertificate, KindDNSCredential} {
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
	if set.Allow != nil {
		skip, err := a.applyAllow(ctx, *set.Allow)
		if err != nil {
			return fmt.Errorf("store the allow list copy: %w", err)
		}
		if skip != "" {
			r.skipped = append(r.skipped, skip)
		}
	}
	if set.ScannerRules != nil {
		skip, err := a.applyRules(ctx, *set.ScannerRules)
		if err != nil {
			return fmt.Errorf("store the blocking rules copy: %w", err)
		}
		if skip != "" {
			r.skipped = append(r.skipped, skip)
		}
	}
	var blockDel []string
	for _, ref := range del {
		if ref.Kind == KindFleetBlock {
			blockDel = append(blockDel, ref.OriginID)
		}
	}
	if a.o.Blocks != nil && len(set.Blocks)+len(blockDel) > 0 {
		skip, err := a.applyBlocks(ctx, set.Blocks, blockDel)
		if err != nil {
			return fmt.Errorf("apply the fleet blocks: %w", err)
		}
		r.skipped = append(r.skipped, skip...)
	}
	removed := slices.ContainsFunc(del, func(ref CopyRef) bool { return ref.Kind == KindProbe })
	r.skipped = append(r.skipped, a.applyProbes(ctx, set.Probes, removed)...)
	a.stateMu.Lock()
	a.skipped = r.skipped
	a.stateMu.Unlock()
	return nil
}

// ---- member HTTP handlers (/fleet/shares on the controller connection) ----

func (m *Member) getShares(w http.ResponseWriter, r *http.Request) {
	blocksOK, blocksNote := m.o.Shares.blocksAnswer(r.Context()) // first: without the right the copies are released
	copies, skipped, err := m.o.Shares.State(r.Context())
	if err != nil {
		m.o.Log.Error("fleet: shared copies", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
		return
	}
	allowed, note := m.o.Shares.probesAnswer(r.Context())
	if note != "" && !slices.Contains(skipped, note) {
		skipped = append(skipped, note)
	}
	if blocksNote != "" && !slices.Contains(skipped, blocksNote) {
		skipped = append(skipped, blocksNote)
	}
	if blocksOK != nil && *blocksOK {
		copies = append(copies, CopyState{Kind: KindFleetBlocks, OriginID: FleetBlocksObject})
	}
	if r.Method == http.MethodGet && r.Header.Get(headerSync) != "" {
		m.armProbes()
	}
	writeJSON(w, sharesState{Copies: copies, Skipped: orEmpty(skipped), ProbesAllowed: allowed, BlocksAllowed: blocksOK})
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
