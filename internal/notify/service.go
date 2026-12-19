package notify

import (
	"context"
	"crypto/ecdh"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/mileusna/useragent"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// HostLister lists the hosts (*proxy.Service): rule validation, host names and the admin URL in messages.
type HostLister interface {
	ListHosts(ctx context.Context) ([]hosts.Host, error)
}

// CertLister lists the certificates (*certs.Service) for the expiry watcher.
type CertLister interface {
	ListCertificates(ctx context.Context) ([]certs.Certificate, error)
}

type Options struct {
	Store    *store.Store
	Box      *secretbox.Box
	Audit    *audit.Logger
	Metrics  *metrics.Metrics // nil in tests
	Hosts    HostLister
	Certs    CertLister      // nil: no expiry watcher
	Release  *ReleaseChecker // nil: no update check
	Location *time.Location  // quiet hours; nil = time.Local
	Version  string
	Now      func() time.Time
	Log      *slog.Logger
}

// ErrRateLimited: more than 10 test messages in the last minute.
var ErrRateLimited = errors.New("too many test messages, wait a minute")

const (
	maxNameLen       = 100
	maxRuleChannels  = 20
	maxSubscriptions = 20
	maxEndpointLen   = 2048
	testLimit        = 10
	testWindow       = time.Minute
)

// TestResult is the outcome of a test message. Detail is "Sent." or the scrubbed error text.
type TestResult struct {
	OK     bool
	Detail string
}

// SubscriptionInput is a browser's PushSubscription plus an optional name and its User-Agent (for the label).
type SubscriptionInput struct {
	Endpoint, P256DH, Auth, Name, UserAgent string
}

// Service is the only writer of notification data. Publish and Resolve only enqueue; Run stores the events and
// sends the deliveries. Returned channels have every secret value emptied (keys kept); returned subscriptions
// have no endpoint or keys.
type Service struct {
	st      *store.Store
	repo    *Repo
	box     *secretbox.Box
	audit   *audit.Logger
	metrics *metrics.Metrics
	hosts   HostLister
	certs   CertLister
	release *ReleaseChecker
	loc     *time.Location
	version string
	now     func() time.Time
	log     *slog.Logger
	env     *sendEnv
	// send delivers one message; tests replace it.
	send func(ctx context.Context, ch Channel, m Message) error

	queue        chan queued
	wake         chan struct{}
	lastDropWarn atomic.Int64 // unix ms of the last "queue full" warning

	// mu serialises CRUD writes. It is never held while sending.
	mu sync.Mutex

	vapidMu   sync.Mutex
	vapidKeys *vapidKeys // cached after the first successful load

	testMu sync.Mutex
	tests  []time.Time // send times of the test messages of the last minute

	warnMu sync.Mutex
	warned map[string]time.Time // channel ID → time of the last "secrets cannot be read" warning

	fleetMu  sync.RWMutex // fleet hooks (fleet.go)
	onChange func()
	managed  func(ctx context.Context, kind, id string) bool
	pushPath func(ctx context.Context, eventPath string) string

	resolvedMu sync.Mutex
	resolved   map[string]time.Time // "<fleet.* type>\x00<key>" → time of the last resolve (memory only, 24 h)
}

func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Location == nil {
		o.Location = time.Local
	}
	s := &Service{
		st: o.Store, box: o.Box, audit: o.Audit, metrics: o.Metrics, hosts: o.Hosts, certs: o.Certs, release: o.Release,
		loc: o.Location, version: o.Version, now: o.Now, log: o.Log,
		queue: make(chan queued, events.QueueSize), wake: make(chan struct{}, 1),
	}
	s.repo = NewRepo(o.Store, o.Box, o.Now)
	s.env = &sendEnv{HTTP: newHTTPClient(), Now: o.Now, push: &pushEnv{keys: s.vapid, subject: s.pushSubject, fleetPath: s.fleetPushPath, repo: s.repo, db: o.Store.DB, log: o.Log}}
	s.send = func(ctx context.Context, ch Channel, m Message) error {
		f, ok := senders[ch.Type]
		if !ok {
			return &SendError{Text: "unknown channel type", Permanent: true}
		}
		return f(ctx, s.env, ch, m)
	}
	return s
}

func (s *Service) stamp() time.Time { return time.UnixMilli(s.now().UnixMilli()).UTC() }

// write runs fn in a transaction and commits unless dryRun. With SQLite (one connection) fn must only use tx,
// never s.st.DB or the audit logger.
func (s *Service) write(ctx context.Context, dryRun bool, fn func(tx *sql.Tx) error) error {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	if dryRun {
		return nil
	}
	return tx.Commit()
}

func (s *Service) locked(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn()
}

// auditLog writes the audit entry after the commit. A failure is only logged.
func (s *Service) auditLog(ctx context.Context, a proxy.Actor, action, kind, id string, details map[string]any) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, action, kind, id, details); err != nil {
		s.log.Error("writing audit entry failed", "action", action, "target", id, "error", err)
	}
}

func (s *Service) countEvent(eventType string) {
	if s.metrics != nil {
		s.metrics.NotificationEvent(eventType)
	}
}

func (s *Service) countDelivery(channelType, outcome string) {
	if s.metrics != nil {
		s.metrics.NotificationDelivery(channelType, outcome)
	}
}

// vapid loads (or creates) the VAPID key once; concurrent first calls wait, an error is retried next time.
func (s *Service) vapid(ctx context.Context) (vapidKeys, error) {
	s.vapidMu.Lock()
	defer s.vapidMu.Unlock()
	if s.vapidKeys != nil {
		return *s.vapidKeys, nil
	}
	k, err := loadOrCreateVAPID(ctx, s.st, s.box)
	if err != nil {
		return vapidKeys{}, err
	}
	s.vapidKeys = &k
	return k, nil
}

// pushSubject is the web_push_contact setting ("" when unset or unreadable).
func (s *Service) pushSubject(ctx context.Context) string {
	st, err := s.repo.LoadSettings(ctx)
	if err != nil {
		return ""
	}
	return st.WebPushContact
}

// VAPIDPublicKey returns the applicationServerKey for browsers; the key is created on first use.
func (s *Service) VAPIDPublicKey(ctx context.Context) (string, error) {
	k, err := s.vapid(ctx)
	if err != nil {
		return "", err
	}
	return k.PublicKey(), nil
}

// ---- validation helpers ----

func validName(field, name string) (string, error) {
	name = strings.TrimSpace(name)
	if n := utf8.RuneCountInString(name); n < 1 || n > maxNameLen {
		return "", invalid(field, "must be 1 to %d characters", maxNameLen)
	}
	if strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", invalid(field, "must not contain control characters")
	}
	return name, nil
}

func nonEmpty(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

func duplicate(list []string) (string, bool) {
	seen := map[string]bool{}
	for _, v := range list {
		if seen[v] {
			return v, true
		}
		seen[v] = true
	}
	return "", false
}

// ---- channels ----

func redact(c Channel) Channel {
	sec := make(map[string]string, len(c.Secrets))
	for k := range c.Secrets {
		sec[k] = ""
	}
	c.Secrets = sec
	return c
}

func channelDetails(c Channel) map[string]any {
	fields := slices.Sorted(maps.Keys(c.Secrets))
	if fields == nil {
		fields = []string{}
	}
	return map[string]any{"name": c.Name, "type": c.Type, "enabled": c.Enabled, "config": c.Config, "secret_fields": fields}
}

// secretsUnreadableText is the delivery error of a channel whose secrets cannot be opened.
const secretsUnreadableText = "cannot read channel secrets"

// warnUnreadable logs at most once per channel and hour.
func (s *Service) warnUnreadable(c Channel) {
	if !c.secretsUnreadable {
		return
	}
	now := s.now()
	s.warnMu.Lock()
	last, seen := s.warned[c.ID]
	if seen && now.Sub(last) < time.Hour {
		s.warnMu.Unlock()
		return
	}
	if s.warned == nil {
		s.warned = map[string]time.Time{}
	}
	s.warned[c.ID] = now
	s.warnMu.Unlock()
	s.log.Warn("the secrets of a notification channel cannot be read; enter them again", "channel", c.ID, "name", c.Name)
}

// ListChannels returns every channel. A channel whose secrets cannot be read is listed without secret fields.
func (s *Service) ListChannels(ctx context.Context) ([]Channel, error) {
	list, err := s.repo.ListChannels(ctx, s.st.DB, true)
	if err != nil {
		return nil, err
	}
	for i := range list {
		s.warnUnreadable(list[i])
		list[i] = redact(list[i])
	}
	return list, nil
}

// GetChannel returns the channel and, for webpush, its subscriptions.
func (s *Service) GetChannel(ctx context.Context, id string) (Channel, []Subscription, error) {
	c, err := s.repo.GetChannel(ctx, s.st.DB, id, true)
	if err != nil {
		return Channel{}, nil, err
	}
	s.warnUnreadable(c)
	var subs []Subscription
	if c.Type == "webpush" {
		if subs, err = s.ListSubscriptions(ctx, id); err != nil {
			return Channel{}, nil, err
		}
	}
	return redact(c), subs, nil
}

// CreateChannel validates and stores in. Errors: *hosts.ValidationError, ErrInvalidTemplate, hosts.ErrNameTaken.
func (s *Service) CreateChannel(ctx context.Context, a proxy.Actor, in Channel, dryRun bool) (Channel, error) {
	name, err := validName("name", in.Name)
	if err != nil {
		return Channel{}, err
	}
	c := Channel{Name: name, Type: in.Type, Enabled: in.Enabled, Config: maps.Clone(in.Config), Secrets: nonEmpty(in.Secrets)}
	if err := validateChannelFleet(&c, isFleetApply(ctx)); err != nil {
		return Channel{}, err
	}
	err = s.locked(func() error {
		return s.write(ctx, dryRun, func(tx *sql.Tx) error {
			if err := s.repo.CreateChannel(ctx, tx, &c); err != nil {
				return err
			}
			return fleetCommit(ctx, tx, c.ID)
		})
	})
	if err != nil {
		return Channel{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "notification_channel.created", "notification_channel", c.ID, map[string]any{"after": channelDetails(c)})
		s.changed()
	}
	return redact(c), nil
}

// UpdateChannel replaces the channel (Ruling 7): sent secrets replace all secrets; without secrets the stored
// ones are kept only while the type and the endpoint stay the same, else a validation error on "secrets". A copy
// of the fleet controller answers ErrFleetManaged; the fleet apply always replaces the secrets.
func (s *Service) UpdateChannel(ctx context.Context, a proxy.Actor, id string, in Channel, dryRun bool) (Channel, error) {
	name, err := validName("name", in.Name)
	if err != nil {
		return Channel{}, err
	}
	if err := s.guardFleet(ctx, FleetKindChannel, id); err != nil {
		return Channel{}, err
	}
	fleetApply := isFleetApply(ctx)
	var before, c Channel
	err = s.locked(func() error {
		old, err := s.repo.GetChannel(ctx, s.st.DB, id, true)
		if err != nil {
			return err
		}
		if old.Type == "webpush" && in.Type != old.Type {
			n, err := s.repo.CountSubscriptions(ctx, s.st.DB, id)
			if err != nil {
				return err
			}
			if n > 0 {
				return invalid("type", "remove the subscribed browsers first")
			}
		}
		c = Channel{ID: id, Name: name, Type: in.Type, Enabled: in.Enabled, Config: maps.Clone(in.Config),
			LastSuccessAt: old.LastSuccessAt, LastErrorAt: old.LastErrorAt, LastError: old.LastError}
		keep := len(nonEmpty(in.Secrets)) == 0 && !fleetApply
		if keep {
			if c.Type != old.Type {
				return invalid("secrets", "must be entered again when the channel type changes")
			}
			if old.secretsUnreadable {
				return invalid("secrets", "cannot be read; enter them again")
			}
			c.Secrets = maps.Clone(old.Secrets)
		} else {
			c.Secrets = nonEmpty(in.Secrets)
		}
		_, keptVAPID := c.Secrets[FleetVAPIDSecret]
		if err := validateChannelFleet(&c, fleetApply || (keep && keptVAPID)); err != nil {
			return err
		}
		if keep && endpointOf(c) != endpointOf(old) {
			return invalid("secrets", "must be entered again when the server changes")
		}
		before = old
		return s.write(ctx, dryRun, func(tx *sql.Tx) error {
			if err := s.repo.UpdateChannel(ctx, tx, &c); err != nil {
				return err
			}
			return fleetCommit(ctx, tx, c.ID)
		})
	})
	if err != nil {
		return Channel{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "notification_channel.updated", "notification_channel", id,
			map[string]any{"before": channelDetails(before), "after": channelDetails(c)})
		s.changed()
	}
	return redact(c), nil
}

// DeleteChannel deletes the channel and its subscriptions. ErrInUse while a rule uses it. Unreadable secrets do
// not block it (the audit entry then lists no secret fields).
func (s *Service) DeleteChannel(ctx context.Context, a proxy.Actor, id string, dryRun bool) (Channel, error) {
	if err := s.guardFleet(ctx, FleetKindChannel, id); err != nil {
		return Channel{}, err
	}
	var old Channel
	err := s.locked(func() error {
		return s.write(ctx, dryRun, func(tx *sql.Tx) error {
			var err error
			if old, err = s.repo.GetChannel(ctx, tx, id, true); err != nil {
				return err
			}
			if err := s.repo.DeleteChannel(ctx, tx, id); err != nil {
				return err
			}
			return fleetCommit(ctx, tx, id)
		})
	})
	if err != nil {
		return Channel{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "notification_channel.deleted", "notification_channel", id, map[string]any{"before": channelDetails(old)})
		s.changed()
	}
	return redact(old), nil
}

// takeTestSlot reports whether another test message is allowed (at most 10 in the last minute).
func (s *Service) takeTestSlot() bool {
	s.testMu.Lock()
	defer s.testMu.Unlock()
	now := s.now()
	s.tests = slices.DeleteFunc(s.tests, func(t time.Time) bool { return now.Sub(t) >= testWindow })
	if len(s.tests) >= testLimit {
		return false
	}
	s.tests = append(s.tests, now)
	return true
}

// TestChannel sends a test message now, bypassing rules, deduplication and quiet hours (Ruling 22). The result
// is stored as a notify.test event with one delivery. A failed send is a result with OK false, not an error.
func (s *Service) TestChannel(ctx context.Context, a proxy.Actor, id string, dryRun bool) (TestResult, error) {
	ch, err := s.repo.GetChannel(ctx, s.st.DB, id, true)
	if err != nil {
		return TestResult{}, err
	}
	if ch.secretsUnreadable {
		s.warnUnreadable(ch)
		return TestResult{}, invalid("secrets", "cannot be read; enter them again")
	}
	if err := validateChannelFleet(&ch, true); err != nil {
		return TestResult{}, err
	}
	if dryRun {
		return TestResult{OK: true, Detail: "Dry run: nothing was sent."}, nil
	}
	if !s.takeTestSlot() {
		return TestResult{}, ErrRateLimited
	}
	ev := EventRecord{
		Time: s.stamp(), Type: events.NotifyTest, Severity: events.Info, Key: ch.ID,
		Title:   "Test notification from npme",
		Message: fmt.Sprintf("This is a test message for the channel %q. If you can read it, the channel works.", ch.Name),
		Fields:  map[string]string{"channel_name": ch.Name}, Path: "/",
	}
	msg := s.message(ev, s.hostInfo(ctx))
	sctx, cancel := context.WithTimeout(ctx, sendTimeout)
	sendErr := s.send(sctx, ch, msg)
	cancel()

	ctx = context.WithoutCancel(ctx)
	at := s.stamp()
	res := TestResult{OK: true, Detail: "Sent."}
	d := Delivery{ChannelID: ch.ID, ChannelName: ch.Name, ChannelType: ch.Type, Status: "sent", Attempts: 1}
	errText := ""
	if sendErr != nil {
		errText = errorText(sendErr, ch)
		res = TestResult{OK: false, Detail: errText}
		d.Status, d.LastError = "failed", errText
		if permanent(sendErr) {
			d.Reason = "permanent_error"
		}
	}
	err = s.write(ctx, false, func(tx *sql.Tx) error {
		if err := s.repo.InsertEvent(ctx, tx, &ev); err != nil {
			return err
		}
		d.EventID = ev.ID
		return s.repo.InsertDelivery(ctx, tx, &d)
	})
	if err != nil {
		s.log.Error("storing a test notification failed", "channel", ch.ID, "error", err)
	}
	s.channelResult(ctx, ch.ID, at, errText)
	s.countEvent(events.NotifyTest)
	s.countDelivery(ch.Type, d.Status)
	s.auditLog(ctx, a, "notification_channel.tested", "notification_channel", ch.ID, map[string]any{"name": ch.Name, "ok": res.OK})
	return res, nil
}

// channelResult stores last_success_at or last_error of a channel; failures are only logged.
func (s *Service) channelResult(ctx context.Context, id string, at time.Time, errText string) {
	if err := s.repo.SetChannelResult(ctx, s.st.DB, id, at, errText); err != nil && !errors.Is(err, hosts.ErrNotFound) {
		s.log.Warn("storing the channel result failed", "channel", id, "error", err)
	}
}

// ---- Web Push subscriptions ----

func blankSubscription(sub Subscription) Subscription {
	sub.Endpoint, sub.P256DH, sub.Auth = "", "", ""
	return sub
}

// ListSubscriptions returns the subscriptions of a channel without endpoints and keys (they are not opened).
func (s *Service) ListSubscriptions(ctx context.Context, channelID string) ([]Subscription, error) {
	list, _, err := s.repo.ListSubscriptions(ctx, s.st.DB, channelID, false)
	return list, err
}

func uaLabel(ua string) string {
	p := useragent.Parse(ua)
	switch {
	case p.Name != "" && p.OS != "":
		return p.Name + " on " + p.OS
	case p.Name != "":
		return p.Name
	}
	return "Browser"
}

func newSubscription(channelID string, in SubscriptionInput) (Subscription, error) {
	ep := strings.TrimSpace(in.Endpoint)
	if len(ep) > maxEndpointLen {
		return Subscription{}, invalid("endpoint", "is longer than %d characters", maxEndpointLen)
	}
	u, err := url.Parse(ep)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return Subscription{}, invalid("endpoint", "must be an https:// URL")
	}
	if net.ParseIP(u.Hostname()) != nil {
		return Subscription{}, invalid("endpoint", "must use a DNS name, not an IP address")
	}
	p256dh := strings.TrimRight(strings.TrimSpace(in.P256DH), "=")
	if raw, err := b64.DecodeString(p256dh); err != nil {
		return Subscription{}, invalid("p256dh", "must be base64url")
	} else if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
		return Subscription{}, invalid("p256dh", "is not a P-256 public key")
	}
	auth := strings.TrimRight(strings.TrimSpace(in.Auth), "=")
	if raw, err := b64.DecodeString(auth); err != nil || len(raw) != 16 {
		return Subscription{}, invalid("auth", "must be 16 bytes in base64url")
	}
	label := strings.TrimSpace(in.Name)
	if label == "" {
		label = truncateRunes(uaLabel(in.UserAgent), maxNameLen)
	}
	if label, err = validName("name", label); err != nil {
		return Subscription{}, err
	}
	return Subscription{ChannelID: channelID, Label: label, EndpointHost: u.Hostname(), Endpoint: ep, P256DH: p256dh, Auth: auth}, nil
}

// AddSubscription stores a browser subscription of a webpush channel (at most 20 per channel). A browser that
// subscribes again replaces its old subscription; a browser belongs to one channel, so a subscription of the
// same browser in another channel is deleted (and audited as deleted).
func (s *Service) AddSubscription(ctx context.Context, a proxy.Actor, channelID string, in SubscriptionInput) (Subscription, error) {
	sub, err := newSubscription(channelID, in)
	if err != nil {
		return Subscription{}, err
	}
	if err := s.guardFleet(ctx, FleetKindChannel, channelID); err != nil {
		return Subscription{}, err
	}
	var (
		chName, movedFrom string
		moved             Subscription
	)
	err = s.locked(func() error {
		if err := s.guardMove(ctx, channelID, endpointHash(sub.Endpoint)); err != nil {
			return err
		}
		return s.write(ctx, false, func(tx *sql.Tx) error {
			ch, err := s.repo.GetChannel(ctx, tx, channelID, false)
			if err != nil {
				return err
			}
			if ch.Type != "webpush" {
				return invalid("channel_id", "is not a browser push channel")
			}
			list, _, err := s.repo.ListSubscriptions(ctx, tx, channelID, false)
			if err != nil {
				return err
			}
			hash := endpointHash(sub.Endpoint)
			replace := slices.ContainsFunc(list, func(x Subscription) bool { return x.EndpointHash == hash })
			if !replace && len(list) >= maxSubscriptions {
				return invalid("endpoint", "a channel can have at most %d browsers; remove one first", maxSubscriptions)
			}
			if !replace {
				prev, found, err := s.repo.SubscriptionByHash(ctx, tx, hash)
				if err != nil {
					return err
				}
				if found {
					other, err := s.repo.GetChannel(ctx, tx, prev.ChannelID, false)
					if err != nil && !errors.Is(err, hosts.ErrNotFound) {
						return err
					}
					moved, movedFrom = prev, other.Name
				}
			}
			chName = ch.Name
			if err := s.repo.AddSubscription(ctx, tx, &sub); err != nil {
				return err
			}
			return fleetCommit(ctx, tx, sub.ID)
		})
	})
	if err != nil {
		return Subscription{}, err
	}
	s.changed()
	if moved.ID != "" {
		s.auditLog(ctx, a, "notification_subscription.deleted", "notification_subscription", moved.ID,
			map[string]any{"channel": movedFrom, "label": moved.Label, "endpoint_host": moved.EndpointHost})
	}
	s.auditLog(ctx, a, "notification_subscription.added", "notification_subscription", sub.ID,
		map[string]any{"channel": chName, "label": sub.Label, "endpoint_host": sub.EndpointHost})
	return blankSubscription(sub), nil
}

func (s *Service) DeleteSubscription(ctx context.Context, a proxy.Actor, channelID, id string) (Subscription, error) {
	if err := s.guardFleet(ctx, FleetKindChannel, channelID); err != nil {
		return Subscription{}, err
	}
	if err := s.guardFleet(ctx, FleetKindSubscription, id); err != nil {
		return Subscription{}, err
	}
	var (
		sub    Subscription
		chName string
	)
	err := s.locked(func() error {
		return s.write(ctx, false, func(tx *sql.Tx) error {
			ch, err := s.repo.GetChannel(ctx, tx, channelID, false)
			if err != nil {
				return err
			}
			list, _, err := s.repo.ListSubscriptions(ctx, tx, channelID, false)
			if err != nil {
				return err
			}
			i := slices.IndexFunc(list, func(x Subscription) bool { return x.ID == id })
			if i < 0 {
				return hosts.ErrNotFound
			}
			sub, chName = list[i], ch.Name
			if err := s.repo.DeleteSubscription(ctx, tx, channelID, id); err != nil {
				return err
			}
			return fleetCommit(ctx, tx, id)
		})
	})
	if err != nil {
		return Subscription{}, err
	}
	s.changed()
	s.auditLog(ctx, a, "notification_subscription.deleted", "notification_subscription", id,
		map[string]any{"channel": chName, "label": sub.Label, "endpoint_host": sub.EndpointHost})
	return blankSubscription(sub), nil
}

// ---- rules ----

var hhmmRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

func ruleDetails(r Rule) map[string]any {
	list := func(v []string) []string {
		if v == nil {
			return []string{}
		}
		return v
	}
	return map[string]any{
		"name": r.Name, "enabled": r.Enabled, "event_types": list(r.EventTypes), "host_ids": list(r.HostIDs),
		"channel_ids": list(r.ChannelIDs), "repeat_minutes": r.RepeatMinutes, "quiet_start": r.QuietStart, "quiet_end": r.QuietEnd,
	}
}

// validateRule checks everything except the existence of the channels (checked in the write transaction).
// storedHosts are the host IDs the rule already has: they may belong to deleted hosts (Ruling 23: such a rule
// matches nothing), so only other host IDs must exist.
func (s *Service) validateRule(ctx context.Context, in Rule, storedHosts []string) (Rule, error) {
	name, err := validName("name", in.Name)
	if err != nil {
		return Rule{}, err
	}
	r := Rule{Name: name, Enabled: in.Enabled, EventTypes: slices.Clone(in.EventTypes), HostIDs: slices.Clone(in.HostIDs),
		ChannelIDs: slices.Clone(in.ChannelIDs), RepeatMinutes: in.RepeatMinutes,
		QuietStart: strings.TrimSpace(in.QuietStart), QuietEnd: strings.TrimSpace(in.QuietEnd)}
	switch {
	case len(r.EventTypes) == 0:
		return Rule{}, invalid("event_types", "select at least one event type")
	case slices.Contains(r.EventTypes, "*"):
		if len(r.EventTypes) != 1 {
			return Rule{}, invalid("event_types", `"*" cannot be combined with other event types`)
		}
	default:
		for _, id := range r.EventTypes {
			if t, ok := events.Lookup(id); !ok || t.Internal {
				return Rule{}, invalid("event_types", "unknown event type %q", id)
			}
		}
		if d, ok := duplicate(r.EventTypes); ok {
			return Rule{}, invalid("event_types", "%q is listed twice", d)
		}
	}
	if n := len(r.ChannelIDs); n < 1 || n > maxRuleChannels {
		return Rule{}, invalid("channel_ids", "select 1 to %d channels", maxRuleChannels)
	}
	if d, ok := duplicate(r.ChannelIDs); ok {
		return Rule{}, invalid("channel_ids", "%q is listed twice", d)
	}
	if d, ok := duplicate(r.HostIDs); ok {
		return Rule{}, invalid("host_ids", "%q is listed twice", d)
	}
	if len(r.HostIDs) > 0 {
		known := map[string]bool{}
		if s.hosts != nil {
			list, err := s.hosts.ListHosts(ctx)
			if err != nil {
				return Rule{}, err
			}
			for _, h := range list {
				known[h.ID] = true
			}
		}
		for _, id := range r.HostIDs {
			if !known[id] && !slices.Contains(storedHosts, id) {
				return Rule{}, invalid("host_ids", "host %q does not exist", id)
			}
		}
	}
	if r.RepeatMinutes != 0 && (r.RepeatMinutes < 15 || r.RepeatMinutes > 43200) {
		return Rule{}, invalid("repeat_minutes", "must be 0 (never) or 15 to 43200")
	}
	switch {
	case r.QuietStart == "" && r.QuietEnd == "":
	case r.QuietStart == "" || r.QuietEnd == "":
		return Rule{}, invalid("quiet_start", "quiet hours need a start and an end")
	case !hhmmRe.MatchString(r.QuietStart):
		return Rule{}, invalid("quiet_start", "must be HH:MM")
	case !hhmmRe.MatchString(r.QuietEnd):
		return Rule{}, invalid("quiet_end", "must be HH:MM")
	case r.QuietStart == r.QuietEnd:
		return Rule{}, invalid("quiet_end", "must differ from the start")
	}
	return r, nil
}

func (s *Service) checkRuleChannels(ctx context.Context, tx *sql.Tx, ids []string) error {
	for _, id := range ids {
		if _, err := s.repo.GetChannel(ctx, tx, id, false); errors.Is(err, hosts.ErrNotFound) {
			return invalid("channel_ids", "channel %q does not exist", id)
		} else if err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ListRules(ctx context.Context) ([]Rule, error) {
	return s.repo.ListRules(ctx, s.st.DB)
}

func (s *Service) GetRule(ctx context.Context, id string) (Rule, error) {
	return s.repo.GetRule(ctx, s.st.DB, id)
}

func (s *Service) CreateRule(ctx context.Context, a proxy.Actor, in Rule, dryRun bool) (Rule, error) {
	r, err := s.validateRule(ctx, in, nil)
	if err != nil {
		return Rule{}, err
	}
	err = s.locked(func() error {
		return s.write(ctx, dryRun, func(tx *sql.Tx) error {
			if err := s.checkRuleChannels(ctx, tx, r.ChannelIDs); err != nil {
				return err
			}
			if err := s.repo.CreateRule(ctx, tx, &r); err != nil {
				return err
			}
			return fleetCommit(ctx, tx, r.ID)
		})
	})
	if err != nil {
		return Rule{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "notification_rule.created", "notification_rule", r.ID, map[string]any{"after": ruleDetails(r)})
		s.changed()
	}
	return r, nil
}

// UpdateRule replaces the rule. Host IDs the rule already has may belong to deleted hosts; new ones must exist.
func (s *Service) UpdateRule(ctx context.Context, a proxy.Actor, id string, in Rule, dryRun bool) (Rule, error) {
	if err := s.guardFleet(ctx, FleetKindRule, id); err != nil {
		return Rule{}, err
	}
	var old, r Rule
	err := s.locked(func() error {
		var err error
		if old, err = s.repo.GetRule(ctx, s.st.DB, id); err != nil {
			return err
		}
		if r, err = s.validateRule(ctx, in, old.HostIDs); err != nil {
			return err
		}
		r.ID = id
		return s.write(ctx, dryRun, func(tx *sql.Tx) error {
			if err := s.checkRuleChannels(ctx, tx, r.ChannelIDs); err != nil {
				return err
			}
			if err := s.repo.UpdateRule(ctx, tx, &r); err != nil {
				return err
			}
			return fleetCommit(ctx, tx, id)
		})
	})
	if err != nil {
		return Rule{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "notification_rule.updated", "notification_rule", id,
			map[string]any{"before": ruleDetails(old), "after": ruleDetails(r)})
		s.changed()
	}
	return r, nil
}

func (s *Service) DeleteRule(ctx context.Context, a proxy.Actor, id string, dryRun bool) (Rule, error) {
	if err := s.guardFleet(ctx, FleetKindRule, id); err != nil {
		return Rule{}, err
	}
	var old Rule
	err := s.locked(func() error {
		return s.write(ctx, dryRun, func(tx *sql.Tx) error {
			var err error
			if old, err = s.repo.GetRule(ctx, tx, id); err != nil {
				return err
			}
			if err := s.repo.DeleteRule(ctx, tx, id); err != nil {
				return err
			}
			return fleetCommit(ctx, tx, id)
		})
	})
	if err != nil {
		return Rule{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "notification_rule.deleted", "notification_rule", id, map[string]any{"before": ruleDetails(old)})
		s.changed()
	}
	return old, nil
}

// ---- history and settings ----

// ListEvents returns stored events newest first with their deliveries; eventType "" = every type.
func (s *Service) ListEvents(ctx context.Context, limit int, cursor *audit.Cursor, eventType string) ([]EventRecord, error) {
	return s.repo.ListEvents(ctx, s.st.DB, limit, cursor, eventType)
}

func (s *Service) Settings(ctx context.Context) (Settings, error) { return s.repo.LoadSettings(ctx) }

func validateSettings(st *Settings) error {
	if st.HistoryDays < 1 || st.HistoryDays > 365 {
		return invalid("history_days", "must be 1 to 365")
	}
	if st.CertExpiryDays < 1 || st.CertExpiryDays > 60 {
		return invalid("cert_expiry_days", "must be 1 to 60")
	}
	st.WebPushContact = strings.TrimSpace(st.WebPushContact)
	if c := st.WebPushContact; c != "" {
		a, err := mail.ParseAddress(c)
		if err != nil || a.Address != c || len(c) > 254 {
			return invalid("web_push_contact", "must be an e-mail address like admin@example.com")
		}
	}
	return nil
}

// UpdateSettings validates and stores in (audit settings.notifications_updated). dryRun only validates.
func (s *Service) UpdateSettings(ctx context.Context, a proxy.Actor, in Settings, dryRun bool) (Settings, error) {
	if err := validateSettings(&in); err != nil {
		return Settings{}, err
	}
	if dryRun {
		return in, nil
	}
	var before Settings
	err := s.locked(func() error {
		var err error
		if before, err = s.repo.LoadSettings(ctx); err != nil {
			s.log.Warn("stored notification settings are unreadable, replacing them", "error", err)
			before = DefaultSettings()
		}
		return s.repo.SaveSettings(ctx, in)
	})
	if err != nil {
		return Settings{}, err
	}
	s.auditLog(ctx, a, "settings.notifications_updated", "notification_settings", "", map[string]any{"before": before, "after": in})
	return in, nil
}
