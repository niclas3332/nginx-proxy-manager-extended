package notify

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Kinds of the objects the fleet copies from its controller (fleet_copies.kind).
const (
	FleetKindChannel      = "notify_channel"
	FleetKindRule         = "notify_rule"
	FleetKindSubscription = "push_subscription"
)

// FleetVAPIDSecret is the secret of a webpush channel copied from the fleet controller: the controller's VAPID
// private key (base64url raw P-256 key). Such a channel signs its pushes with it, so browsers subscribed on the
// controller accept them. Only the fleet apply may set it.
const FleetVAPIDSecret = "vapid_private"

// ErrFleetManaged: the object is a copy shared by the fleet controller; only the fleet apply changes it.
var ErrFleetManaged = errors.New("shared by the fleet controller")

// ErrSubscriptionLocal: the fleet apply would move a browser that is subscribed to a local channel.
var ErrSubscriptionLocal = errors.New("this browser is subscribed to a local channel on this instance")

const fleetResolveMaxAge = 24 * time.Hour

type fleetApplyKey struct{}

type fleetCommitFunc func(ctx context.Context, tx *sql.Tx, localID string) error

// WithFleetApply marks ctx as the fleet apply: changes of copied objects are allowed and channel secrets are
// replaced as sent (never kept). It drops a commit function set by WithFleetCommit.
func WithFleetApply(ctx context.Context) context.Context {
	return context.WithValue(ctx, fleetApplyKey{}, fleetCommitFunc(nil))
}

// WithFleetCommit is WithFleetApply plus fn, which runs inside the write transaction of the create, update or
// delete (after the object's own write, with the object's ID), so the object and its fleet_copies row commit
// together. With SQLite fn must only use tx.
func WithFleetCommit(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx, localID string) error) context.Context {
	return context.WithValue(ctx, fleetApplyKey{}, fleetCommitFunc(fn))
}

func isFleetApply(ctx context.Context) bool {
	_, ok := ctx.Value(fleetApplyKey{}).(fleetCommitFunc)
	return ok
}

// fleetCommit runs the commit function of ctx (if any) inside tx.
func fleetCommit(ctx context.Context, tx *sql.Tx, id string) error {
	if fn, _ := ctx.Value(fleetApplyKey{}).(fleetCommitFunc); fn != nil {
		return fn(ctx, tx, id)
	}
	return nil
}

// SetOnChange sets fn, called after a channel, rule or subscription change was committed (the fleet controller
// then pushes the change to its instances). fn must not block.
func (s *Service) SetOnChange(fn func()) {
	s.fleetMu.Lock()
	s.onChange = fn
	s.fleetMu.Unlock()
}

// SetManagedCheck sets fn, which reports whether an object (kind FleetKind*) is a copy of the fleet controller.
// It is never called while a notify transaction is open.
func (s *Service) SetManagedCheck(fn func(ctx context.Context, kind, id string) bool) {
	s.fleetMu.Lock()
	s.managed = fn
	s.fleetMu.Unlock()
}

// SetFleetPushPath sets fn, which returns the link path of pushes sent through a channel copied from the fleet
// controller (the push opens the controller's UI, not this instance's); eventPath is the event's own path.
func (s *Service) SetFleetPushPath(fn func(ctx context.Context, eventPath string) string) {
	s.fleetMu.Lock()
	s.pushPath = fn
	s.fleetMu.Unlock()
}

func (s *Service) changed() {
	s.fleetMu.RLock()
	fn := s.onChange
	s.fleetMu.RUnlock()
	if fn != nil {
		fn()
	}
}

// FleetManaged reports whether the object is a copy shared by the fleet controller.
func (s *Service) FleetManaged(ctx context.Context, kind, id string) bool {
	s.fleetMu.RLock()
	fn := s.managed
	s.fleetMu.RUnlock()
	return fn != nil && fn(ctx, kind, id)
}

// guardFleet refuses changes of a copied object unless ctx is the fleet apply.
func (s *Service) guardFleet(ctx context.Context, kind, id string) error {
	if !isFleetApply(ctx) && s.FleetManaged(ctx, kind, id) {
		return ErrFleetManaged
	}
	return nil
}

// guardMove protects both sides when a subscription would move a browser from another channel (a browser
// belongs to one channel): a user may not take a copied subscription or a browser of a copied channel, and the
// fleet apply never takes a local subscription. It runs under s.mu before the write transaction.
func (s *Service) guardMove(ctx context.Context, channelID, hash string) error {
	prev, found, err := s.repo.SubscriptionByHash(ctx, s.st.DB, hash)
	if err != nil || !found || prev.ChannelID == channelID {
		return err
	}
	if isFleetApply(ctx) {
		if !s.FleetManaged(ctx, FleetKindSubscription, prev.ID) {
			return ErrSubscriptionLocal
		}
		return nil
	}
	if s.FleetManaged(ctx, FleetKindChannel, prev.ChannelID) || s.FleetManaged(ctx, FleetKindSubscription, prev.ID) {
		return ErrFleetManaged
	}
	return nil
}

func (s *Service) fleetPushPath(ctx context.Context, eventPath string) string {
	s.fleetMu.RLock()
	fn := s.pushPath
	s.fleetMu.RUnlock()
	if fn == nil {
		return ""
	}
	return fn(ctx, eventPath)
}

// validateChannelFleet is validateChannel that also accepts FleetVAPIDSecret on a webpush channel when allow is
// set (the fleet apply, or a stored copy that keeps its secrets).
func validateChannelFleet(c *Channel, allow bool) error {
	v, has := c.Secrets[FleetVAPIDSecret]
	if !has || !allow || c.Type != "webpush" {
		return validateChannel(c)
	}
	if _, err := vapidFromSecret(v); err != nil {
		return invalid("secrets."+FleetVAPIDSecret, "is not a P-256 private key")
	}
	delete(c.Secrets, FleetVAPIDSecret)
	if err := validateChannel(c); err != nil {
		return err
	}
	c.Secrets[FleetVAPIDSecret] = v
	return nil
}

func vapidFromSecret(v string) (vapidKeys, error) {
	raw, err := b64.DecodeString(strings.TrimRight(strings.TrimSpace(v), "="))
	if err != nil {
		return vapidKeys{}, err
	}
	return vapidFromRaw(raw)
}

// noteFleetResolve remembers when a fleet.* condition ended (memory only, kept 24 h).
func (s *Service) noteFleetResolve(typ, key string, at time.Time) {
	if !strings.HasPrefix(typ, "fleet.") {
		return
	}
	s.resolvedMu.Lock()
	defer s.resolvedMu.Unlock()
	if s.resolved == nil {
		s.resolved = map[string]time.Time{}
	}
	for k, t := range s.resolved {
		if at.Sub(t) > fleetResolveMaxAge {
			delete(s.resolved, k)
		}
	}
	s.resolved[typ+"\x00"+key] = at
}

// fleetResolvedAfter reports whether the fleet.* condition of the event ended after the event was published.
// A pending retry of such an event is then stale (the instance or controller is back).
func (s *Service) fleetResolvedAfter(typ, key string, t time.Time) bool {
	if !strings.HasPrefix(typ, "fleet.") {
		return false
	}
	s.resolvedMu.Lock()
	defer s.resolvedMu.Unlock()
	at, ok := s.resolved[typ+"\x00"+key]
	return ok && at.After(t)
}

// FleetShare is what the fleet controller copies to its instances. It holds secrets: never return it from an API.
type FleetShare struct {
	Channels      []Channel      // with secrets; channels whose secrets cannot be read are left out
	Rules         []Rule         // channel IDs may name a left-out channel
	Subscriptions []Subscription // of webpush channels, with endpoint and keys; unreadable ones are left out
	VAPIDPrivate  string         // base64url raw P-256 key; empty without a webpush channel
}

// FleetShare reads every channel (with secrets), rule and push subscription (with keys) and, when a webpush
// channel exists, this instance's VAPID private key.
func (s *Service) FleetShare(ctx context.Context) (FleetShare, error) {
	var out FleetShare
	chans, err := s.repo.ListChannels(ctx, s.st.DB, true)
	if err != nil {
		return FleetShare{}, err
	}
	webpush := false
	for _, c := range chans {
		if c.secretsUnreadable {
			s.warnUnreadable(c)
			continue
		}
		out.Channels = append(out.Channels, c)
		if c.Type != "webpush" {
			continue
		}
		webpush = true
		subs, unreadable, err := s.repo.ListSubscriptions(ctx, s.st.DB, c.ID, true)
		if err != nil {
			return FleetShare{}, err
		}
		for _, id := range unreadable {
			s.log.Warn("web push: a subscription cannot be read and is not shared with the fleet", "subscription", id)
		}
		out.Subscriptions = append(out.Subscriptions, subs...)
	}
	if out.Rules, err = s.repo.ListRules(ctx, s.st.DB); err != nil {
		return FleetShare{}, err
	}
	if webpush {
		k, err := s.vapid(ctx)
		if err != nil {
			return FleetShare{}, err
		}
		raw, err := k.priv.Bytes()
		if err != nil {
			return FleetShare{}, err
		}
		out.VAPIDPrivate = b64.EncodeToString(raw)
	}
	return out, nil
}
