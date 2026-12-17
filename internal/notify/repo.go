package notify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	settingsKey = "notify.settings"
	pruneChunk  = 5000
)

// Repo stores notification data. Secrets are sealed with secretbox (AAD notify_channel:<id>, notify_push:<id>).
// It never validates. Every method takes a hosts.DBTX so it runs on s.DB or inside a transaction.
type Repo struct {
	s   *store.Store
	box *secretbox.Box
	now func() time.Time
}

func NewRepo(s *store.Store, box *secretbox.Box, now func() time.Time) *Repo {
	return &Repo{s: s, box: box, now: now}
}

func (r *Repo) stamp() time.Time { return time.UnixMilli(r.now().UnixMilli()).UTC() }

func newID(id *string) error {
	if *id != "" {
		return nil
	}
	u, err := uuid.NewV7()
	if err != nil {
		return err
	}
	*id = u.String()
	return nil
}

func toMillis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMillis(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

type scanner interface{ Scan(dest ...any) error }

func (r *Repo) exec(ctx context.Context, q hosts.DBTX, query string, args ...any) (int64, error) {
	res, err := q.ExecContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (r *Repo) exists(ctx context.Context, q hosts.DBTX, query string, args ...any) (bool, error) {
	var id string
	err := q.QueryRowContext(ctx, r.s.Rebind(query), args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func jsonList(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func jsonMap(v map[string]string) string {
	if v == nil {
		v = map[string]string{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// ---- channels ----

const channelCols = "id, name, type, enabled, config_json, secrets_sealed, last_success_at, last_error, last_error_at, created_at, updated_at"

// scanChannel reads a channel row. withSecrets opens the sealed secrets; a blob that cannot be opened or decoded
// leaves Secrets nil and sets secretsUnreadable, so one broken row never blocks reading, listing or deleting.
func (r *Repo) scanChannel(sc scanner, withSecrets bool) (Channel, error) {
	var (
		c                         Channel
		enabled                   int
		config, sealed            string
		lastOK, lastErrAt, cr, up int64
	)
	if err := sc.Scan(&c.ID, &c.Name, &c.Type, &enabled, &config, &sealed, &lastOK, &c.LastError, &lastErrAt, &cr, &up); err != nil {
		return Channel{}, err
	}
	if err := json.Unmarshal([]byte(config), &c.Config); err != nil {
		return Channel{}, fmt.Errorf("channel %s: decode config: %w", c.ID, err)
	}
	if withSecrets && sealed != "" {
		plain, err := r.box.Open(sealed, "notify_channel:"+c.ID)
		if err == nil {
			err = json.Unmarshal(plain, &c.Secrets)
		}
		if err != nil {
			c.Secrets, c.secretsUnreadable = nil, true
		}
	}
	c.Enabled = enabled != 0
	c.LastSuccessAt, c.LastErrorAt = fromMillis(lastOK), fromMillis(lastErrAt)
	c.CreatedAt, c.UpdatedAt = fromMillis(cr), fromMillis(up)
	return c, nil
}

func (r *Repo) sealSecrets(c *Channel) (string, error) {
	if len(c.Secrets) == 0 {
		return "", nil
	}
	b, err := json.Marshal(c.Secrets)
	if err != nil {
		return "", err
	}
	return r.box.Seal(b, "notify_channel:"+c.ID)
}

// ListChannels returns every channel; withSecrets opens their secrets (see scanChannel).
func (r *Repo) ListChannels(ctx context.Context, q hosts.DBTX, withSecrets bool) ([]Channel, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+channelCols+" FROM notify_channels ORDER BY name, id"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Channel
	for rows.Next() {
		c, err := r.scanChannel(rows, withSecrets)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetChannel returns one channel; withSecrets opens its secrets (see scanChannel).
func (r *Repo) GetChannel(ctx context.Context, q hosts.DBTX, id string, withSecrets bool) (Channel, error) {
	c, err := r.scanChannel(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+channelCols+" FROM notify_channels WHERE id = ?"), id), withSecrets)
	if errors.Is(err, sql.ErrNoRows) {
		return Channel{}, hosts.ErrNotFound
	}
	return c, err
}

// CreateChannel sets ID (when empty), CreatedAt and UpdatedAt.
func (r *Repo) CreateChannel(ctx context.Context, q hosts.DBTX, c *Channel) error {
	if err := newID(&c.ID); err != nil {
		return err
	}
	sealed, err := r.sealSecrets(c)
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "INSERT INTO notify_channels ("+channelCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		c.ID, c.Name, c.Type, boolInt(c.Enabled), jsonMap(c.Config), sealed, toMillis(c.LastSuccessAt), c.LastError,
		toMillis(c.LastErrorAt), now.UnixMilli(), now.UnixMilli()); err != nil {
		if store.IsUniqueViolation(err) {
			return hosts.ErrNameTaken
		}
		return err
	}
	c.CreatedAt, c.UpdatedAt = now, now
	return nil
}

// UpdateChannel replaces name, type, enabled, config and secrets. The delivery result fields stay as they are.
func (r *Repo) UpdateChannel(ctx context.Context, q hosts.DBTX, c *Channel) error {
	var created int64
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT created_at FROM notify_channels WHERE id = ?"), c.ID).Scan(&created)
	if errors.Is(err, sql.ErrNoRows) {
		return hosts.ErrNotFound
	}
	if err != nil {
		return err
	}
	sealed, err := r.sealSecrets(c)
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "UPDATE notify_channels SET name = ?, type = ?, enabled = ?, config_json = ?, secrets_sealed = ?, updated_at = ? WHERE id = ?",
		c.Name, c.Type, boolInt(c.Enabled), jsonMap(c.Config), sealed, now.UnixMilli(), c.ID); err != nil {
		if store.IsUniqueViolation(err) {
			return hosts.ErrNameTaken
		}
		return err
	}
	c.CreatedAt, c.UpdatedAt = fromMillis(created), now
	return nil
}

// DeleteChannel returns ErrInUse while a rule references the channel.
func (r *Repo) DeleteChannel(ctx context.Context, q hosts.DBTX, id string) error {
	used, err := r.exists(ctx, q, "SELECT rule_id FROM notify_rule_channels WHERE channel_id = ?", id)
	if err != nil {
		return err
	}
	if used {
		return ErrInUse
	}
	n, err := r.exec(ctx, q, "DELETE FROM notify_channels WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

// SetChannelResult records a delivery result: errText "" = success at `at`, else the error at `at`.
func (r *Repo) SetChannelResult(ctx context.Context, q hosts.DBTX, id string, at time.Time, errText string) error {
	var (
		n   int64
		err error
	)
	if errText == "" {
		n, err = r.exec(ctx, q, "UPDATE notify_channels SET last_success_at = ?, last_error = '' WHERE id = ?", at.UnixMilli(), id)
	} else {
		n, err = r.exec(ctx, q, "UPDATE notify_channels SET last_error = ?, last_error_at = ? WHERE id = ?", errText, at.UnixMilli(), id)
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

// ---- push subscriptions ----

const subCols = "id, channel_id, label, endpoint_host, endpoint_hash, sealed, created_at, last_success_at"

type pushSecret struct {
	Endpoint string `json:"endpoint"`
	P256DH   string `json:"p256dh"`
	Auth     string `json:"auth"`
}

func endpointHash(endpoint string) string {
	sum := sha256.Sum256([]byte(endpoint))
	return hex.EncodeToString(sum[:])
}

// ListSubscriptions returns the subscriptions of a channel. Without withKeys, Endpoint, P256DH and Auth stay empty.
// withKeys opens them; a row that cannot be opened is left out and its ID returned in unreadable.
func (r *Repo) ListSubscriptions(ctx context.Context, q hosts.DBTX, channelID string, withKeys bool) (subs []Subscription, unreadable []string, err error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+subCols+" FROM notify_push_subscriptions WHERE channel_id = ? ORDER BY created_at, id"), channelID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			s      Subscription
			sealed string
			cr, ok int64
		)
		if err := rows.Scan(&s.ID, &s.ChannelID, &s.Label, &s.EndpointHost, &s.EndpointHash, &sealed, &cr, &ok); err != nil {
			return nil, nil, err
		}
		if withKeys {
			var p pushSecret
			plain, err := r.box.Open(sealed, "notify_push:"+s.ID)
			if err == nil {
				err = json.Unmarshal(plain, &p)
			}
			if err != nil {
				unreadable = append(unreadable, s.ID)
				continue
			}
			s.Endpoint, s.P256DH, s.Auth = p.Endpoint, p.P256DH, p.Auth
		}
		s.CreatedAt, s.LastSuccessAt = fromMillis(cr), fromMillis(ok)
		subs = append(subs, s)
	}
	return subs, unreadable, rows.Err()
}

// SubscriptionByHash returns the subscription with the endpoint hash (any channel) without its keys.
func (r *Repo) SubscriptionByHash(ctx context.Context, q hosts.DBTX, hash string) (Subscription, bool, error) {
	var (
		s      Subscription
		sealed string
		cr, ok int64
	)
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT "+subCols+" FROM notify_push_subscriptions WHERE endpoint_hash = ?"), hash).
		Scan(&s.ID, &s.ChannelID, &s.Label, &s.EndpointHost, &s.EndpointHash, &sealed, &cr, &ok)
	if errors.Is(err, sql.ErrNoRows) {
		return Subscription{}, false, nil
	}
	if err != nil {
		return Subscription{}, false, err
	}
	s.CreatedAt, s.LastSuccessAt = fromMillis(cr), fromMillis(ok)
	return s, true, nil
}

// AddSubscription deletes a subscription with the same endpoint first, then inserts s (sets ID and CreatedAt).
func (r *Repo) AddSubscription(ctx context.Context, q hosts.DBTX, s *Subscription) error {
	if err := newID(&s.ID); err != nil {
		return err
	}
	b, err := json.Marshal(pushSecret{Endpoint: s.Endpoint, P256DH: s.P256DH, Auth: s.Auth})
	if err != nil {
		return err
	}
	sealed, err := r.box.Seal(b, "notify_push:"+s.ID)
	if err != nil {
		return err
	}
	s.EndpointHash = endpointHash(s.Endpoint)
	if _, err := r.exec(ctx, q, "DELETE FROM notify_push_subscriptions WHERE endpoint_hash = ?", s.EndpointHash); err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "INSERT INTO notify_push_subscriptions ("+subCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		s.ID, s.ChannelID, s.Label, s.EndpointHost, s.EndpointHash, sealed, now.UnixMilli(), toMillis(s.LastSuccessAt)); err != nil {
		return err
	}
	s.CreatedAt = now
	return nil
}

func (r *Repo) DeleteSubscription(ctx context.Context, q hosts.DBTX, channelID, id string) error {
	n, err := r.exec(ctx, q, "DELETE FROM notify_push_subscriptions WHERE channel_id = ? AND id = ?", channelID, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

func (r *Repo) TouchSubscription(ctx context.Context, q hosts.DBTX, id string, at time.Time) error {
	_, err := r.exec(ctx, q, "UPDATE notify_push_subscriptions SET last_success_at = ? WHERE id = ?", at.UnixMilli(), id)
	return err
}

func (r *Repo) CountSubscriptions(ctx context.Context, q hosts.DBTX, channelID string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT COUNT(*) FROM notify_push_subscriptions WHERE channel_id = ?"), channelID).Scan(&n)
	return n, err
}

// ---- rules ----

const ruleCols = "id, name, enabled, event_types_json, host_ids_json, repeat_minutes, quiet_start, quiet_end, created_at, updated_at"

func scanRule(sc scanner) (Rule, error) {
	var (
		ru            Rule
		enabled       int
		types, hostJS string
		cr, up        int64
	)
	if err := sc.Scan(&ru.ID, &ru.Name, &enabled, &types, &hostJS, &ru.RepeatMinutes, &ru.QuietStart, &ru.QuietEnd, &cr, &up); err != nil {
		return Rule{}, err
	}
	if err := json.Unmarshal([]byte(types), &ru.EventTypes); err != nil {
		return Rule{}, fmt.Errorf("rule %s: decode event types: %w", ru.ID, err)
	}
	if err := json.Unmarshal([]byte(hostJS), &ru.HostIDs); err != nil {
		return Rule{}, fmt.Errorf("rule %s: decode host ids: %w", ru.ID, err)
	}
	ru.Enabled = enabled != 0
	ru.CreatedAt, ru.UpdatedAt = fromMillis(cr), fromMillis(up)
	return ru, nil
}

// ruleChannels returns channel IDs per rule ID (all rules when ruleID is "").
func (r *Repo) ruleChannels(ctx context.Context, q hosts.DBTX, ruleID string) (map[string][]string, error) {
	query, args := "SELECT rule_id, channel_id FROM notify_rule_channels ORDER BY rule_id, channel_id", []any(nil)
	if ruleID != "" {
		query, args = "SELECT rule_id, channel_id FROM notify_rule_channels WHERE rule_id = ? ORDER BY channel_id", []any{ruleID}
	}
	rows, err := q.QueryContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var rid, cid string
		if err := rows.Scan(&rid, &cid); err != nil {
			return nil, err
		}
		out[rid] = append(out[rid], cid)
	}
	return out, rows.Err()
}

func (r *Repo) ListRules(ctx context.Context, q hosts.DBTX) ([]Rule, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+ruleCols+" FROM notify_rules ORDER BY name, id"))
	if err != nil {
		return nil, err
	}
	var out []Rule
	for rows.Next() {
		ru, err := scanRule(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, ru)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close() // SQLite: one connection, finish this result before the next query
	chans, err := r.ruleChannels(ctx, q, "")
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].ChannelIDs = chans[out[i].ID]
	}
	return out, nil
}

func (r *Repo) GetRule(ctx context.Context, q hosts.DBTX, id string) (Rule, error) {
	ru, err := scanRule(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+ruleCols+" FROM notify_rules WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return Rule{}, hosts.ErrNotFound
	}
	if err != nil {
		return Rule{}, err
	}
	chans, err := r.ruleChannels(ctx, q, id)
	if err != nil {
		return Rule{}, err
	}
	ru.ChannelIDs = chans[id]
	return ru, nil
}

func (r *Repo) writeRuleChannels(ctx context.Context, q hosts.DBTX, ru *Rule) error {
	if _, err := r.exec(ctx, q, "DELETE FROM notify_rule_channels WHERE rule_id = ?", ru.ID); err != nil {
		return err
	}
	for _, cid := range ru.ChannelIDs {
		if _, err := r.exec(ctx, q, "INSERT INTO notify_rule_channels (rule_id, channel_id) VALUES (?, ?)", ru.ID, cid); err != nil {
			return err
		}
	}
	return nil
}

// CreateRule sets ID (when empty), CreatedAt and UpdatedAt. Run it in a transaction with other writes.
func (r *Repo) CreateRule(ctx context.Context, q hosts.DBTX, ru *Rule) error {
	if err := newID(&ru.ID); err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "INSERT INTO notify_rules ("+ruleCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		ru.ID, ru.Name, boolInt(ru.Enabled), jsonList(ru.EventTypes), jsonList(ru.HostIDs), ru.RepeatMinutes,
		ru.QuietStart, ru.QuietEnd, now.UnixMilli(), now.UnixMilli()); err != nil {
		if store.IsUniqueViolation(err) {
			return hosts.ErrNameTaken
		}
		return err
	}
	if err := r.writeRuleChannels(ctx, q, ru); err != nil {
		return err
	}
	ru.CreatedAt, ru.UpdatedAt = now, now
	return nil
}

// UpdateRule replaces the rule and rewrites its channel list.
func (r *Repo) UpdateRule(ctx context.Context, q hosts.DBTX, ru *Rule) error {
	var created int64
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT created_at FROM notify_rules WHERE id = ?"), ru.ID).Scan(&created)
	if errors.Is(err, sql.ErrNoRows) {
		return hosts.ErrNotFound
	}
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "UPDATE notify_rules SET name = ?, enabled = ?, event_types_json = ?, host_ids_json = ?, repeat_minutes = ?, quiet_start = ?, quiet_end = ?, updated_at = ? WHERE id = ?",
		ru.Name, boolInt(ru.Enabled), jsonList(ru.EventTypes), jsonList(ru.HostIDs), ru.RepeatMinutes,
		ru.QuietStart, ru.QuietEnd, now.UnixMilli(), ru.ID); err != nil {
		if store.IsUniqueViolation(err) {
			return hosts.ErrNameTaken
		}
		return err
	}
	if err := r.writeRuleChannels(ctx, q, ru); err != nil {
		return err
	}
	ru.CreatedAt, ru.UpdatedAt = fromMillis(created), now
	return nil
}

func (r *Repo) DeleteRule(ctx context.Context, q hosts.DBTX, id string) error {
	n, err := r.exec(ctx, q, "DELETE FROM notify_rules WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

// ---- events and deliveries ----

const eventCols = "id, ts, type, severity, event_key, title, message, host_ids_json, fields_json, path"

// InsertEvent sets ID (when empty) and stores the event. Time must be set. Deliveries are stored separately.
func (r *Repo) InsertEvent(ctx context.Context, q hosts.DBTX, e *EventRecord) error {
	if err := newID(&e.ID); err != nil {
		return err
	}
	_, err := r.exec(ctx, q, "INSERT INTO notify_events ("+eventCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		e.ID, e.Time.UnixMilli(), e.Type, string(e.Severity), e.Key, e.Title, e.Message, jsonList(e.HostIDs), jsonMap(e.Fields), e.Path)
	return err
}

func scanEvent(sc scanner) (EventRecord, error) {
	var (
		e                 EventRecord
		ts                int64
		sev, hostJS, flds string
	)
	if err := sc.Scan(&e.ID, &ts, &e.Type, &sev, &e.Key, &e.Title, &e.Message, &hostJS, &flds, &e.Path); err != nil {
		return EventRecord{}, err
	}
	if err := json.Unmarshal([]byte(hostJS), &e.HostIDs); err != nil {
		return EventRecord{}, fmt.Errorf("event %s: decode host ids: %w", e.ID, err)
	}
	if err := json.Unmarshal([]byte(flds), &e.Fields); err != nil {
		return EventRecord{}, fmt.Errorf("event %s: decode fields: %w", e.ID, err)
	}
	e.Time, e.Severity = fromMillis(ts), events.Severity(sev)
	return e, nil
}

// GetEvent returns one event without its deliveries.
func (r *Repo) GetEvent(ctx context.Context, q hosts.DBTX, id string) (EventRecord, error) {
	e, err := scanEvent(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+eventCols+" FROM notify_events WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return EventRecord{}, hosts.ErrNotFound
	}
	return e, err
}

const deliveryCols = "id, event_id, rule_id, rule_name, channel_id, channel_name, channel_type, status, reason, attempts, next_attempt_at, last_error, created_at, updated_at"

func scanDelivery(sc scanner) (Delivery, error) {
	var (
		d            Delivery
		next, cr, up int64
	)
	if err := sc.Scan(&d.ID, &d.EventID, &d.RuleID, &d.RuleName, &d.ChannelID, &d.ChannelName, &d.ChannelType,
		&d.Status, &d.Reason, &d.Attempts, &next, &d.LastError, &cr, &up); err != nil {
		return Delivery{}, err
	}
	d.NextAttemptAt, d.CreatedAt, d.UpdatedAt = fromMillis(next), fromMillis(cr), fromMillis(up)
	return d, nil
}

// InsertDelivery sets ID (when empty), CreatedAt and UpdatedAt.
func (r *Repo) InsertDelivery(ctx context.Context, q hosts.DBTX, d *Delivery) error {
	if err := newID(&d.ID); err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "INSERT INTO notify_deliveries ("+deliveryCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		d.ID, d.EventID, d.RuleID, d.RuleName, d.ChannelID, d.ChannelName, d.ChannelType, d.Status, d.Reason, d.Attempts,
		toMillis(d.NextAttemptAt), d.LastError, now.UnixMilli(), now.UnixMilli()); err != nil {
		return err
	}
	d.CreatedAt, d.UpdatedAt = now, now
	return nil
}

// UpdateDelivery writes status, reason, attempts, next attempt and last error.
func (r *Repo) UpdateDelivery(ctx context.Context, q hosts.DBTX, d *Delivery) error {
	now := r.stamp()
	n, err := r.exec(ctx, q, "UPDATE notify_deliveries SET status = ?, reason = ?, attempts = ?, next_attempt_at = ?, last_error = ?, updated_at = ? WHERE id = ?",
		d.Status, d.Reason, d.Attempts, toMillis(d.NextAttemptAt), d.LastError, now.UnixMilli(), d.ID)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	d.UpdatedAt = now
	return nil
}

// DueDeliveries returns pending deliveries with next_attempt_at <= now, oldest first.
func (r *Repo) DueDeliveries(ctx context.Context, q hosts.DBTX, now time.Time, limit int) ([]Delivery, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+deliveryCols+" FROM notify_deliveries WHERE status = 'pending' AND next_attempt_at <= ? ORDER BY next_attempt_at, id LIMIT ?"),
		now.UnixMilli(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Delivery
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListEvents returns events newest first (ts DESC, id DESC) after cursor, each with its deliveries.
// eventType "" = every type.
func (r *Repo) ListEvents(ctx context.Context, q hosts.DBTX, limit int, cursor *audit.Cursor, eventType string) ([]EventRecord, error) {
	var (
		where []string
		args  []any
	)
	if eventType != "" {
		where = append(where, "type = ?")
		args = append(args, eventType)
	}
	if cursor != nil {
		where = append(where, "(ts < ? OR (ts = ? AND id < ?))")
		args = append(args, cursor.TS, cursor.TS, cursor.ID)
	}
	query := "SELECT " + eventCols + " FROM notify_events"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY ts DESC, id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := q.QueryContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	var out []EventRecord
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close() // SQLite: one connection, finish this result before the next query
	if len(out) == 0 {
		return out, nil
	}

	idx := make(map[string]int, len(out))
	marks := make([]string, len(out))
	dargs := make([]any, len(out))
	for i, e := range out {
		idx[e.ID], marks[i], dargs[i] = i, "?", e.ID
	}
	drows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+deliveryCols+" FROM notify_deliveries WHERE event_id IN ("+strings.Join(marks, ",")+") ORDER BY created_at, id"), dargs...)
	if err != nil {
		return nil, err
	}
	defer drows.Close()
	for drows.Next() {
		d, err := scanDelivery(drows)
		if err != nil {
			return nil, err
		}
		out[idx[d.EventID]].Deliveries = append(out[idx[d.EventID]].Deliveries, d)
	}
	return out, drows.Err()
}

// ---- dedup ----

func (r *Repo) LastSent(ctx context.Context, q hosts.DBTX, ruleID, typ, key string) (time.Time, bool, error) {
	var ms int64
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT last_sent_at FROM notify_dedup WHERE rule_id = ? AND event_type = ? AND event_key = ?"), ruleID, typ, key).Scan(&ms)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return fromMillis(ms), true, nil
}

func (r *Repo) MarkSent(ctx context.Context, q hosts.DBTX, ruleID, typ, key string, at time.Time) error {
	_, err := r.exec(ctx, q, "INSERT INTO notify_dedup (rule_id, event_type, event_key, last_sent_at) VALUES (?, ?, ?, ?) ON CONFLICT (rule_id, event_type, event_key) DO UPDATE SET last_sent_at = excluded.last_sent_at",
		ruleID, typ, key, at.UnixMilli())
	return err
}

// ClearDedup removes the dedup rows of every rule for the event type and key.
func (r *Repo) ClearDedup(ctx context.Context, q hosts.DBTX, typ, key string) error {
	_, err := r.exec(ctx, q, "DELETE FROM notify_dedup WHERE event_type = ? AND event_key = ?", typ, key)
	return err
}

// Prune deletes events older than eventsBefore with their deliveries (chunks of at most 5000 events) and
// dedup rows last sent before dedupBefore. It returns the number of deleted events plus dedup rows.
func (r *Repo) Prune(ctx context.Context, eventsBefore, dedupBefore time.Time) (int64, error) {
	var total int64
	for {
		rows, err := r.s.DB.QueryContext(ctx, r.s.Rebind("SELECT id FROM notify_events WHERE ts < ? ORDER BY ts, id LIMIT ?"), eventsBefore.UnixMilli(), pruneChunk)
		if err != nil {
			return total, err
		}
		var ids []any
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return total, err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return total, err
		}
		if len(ids) == 0 {
			break
		}
		in := "(" + strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",") + ")"
		if _, err := r.exec(ctx, r.s.DB, "DELETE FROM notify_deliveries WHERE event_id IN "+in, ids...); err != nil {
			return total, err
		}
		n, err := r.exec(ctx, r.s.DB, "DELETE FROM notify_events WHERE id IN "+in, ids...)
		if err != nil {
			return total, err
		}
		total += n
	}
	n, err := r.exec(ctx, r.s.DB, "DELETE FROM notify_dedup WHERE last_sent_at < ?", dedupBefore.UnixMilli())
	return total + n, err
}

// ---- settings ----

// LoadSettings returns the stored settings; a missing key gives the defaults.
func (r *Repo) LoadSettings(ctx context.Context) (Settings, error) {
	v, ok, err := r.s.KVGet(ctx, settingsKey)
	if err != nil {
		return Settings{}, err
	}
	st := DefaultSettings()
	if !ok {
		return st, nil
	}
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		return Settings{}, fmt.Errorf("notify settings: %w", err)
	}
	return st, nil
}

func (r *Repo) SaveSettings(ctx context.Context, st Settings) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return r.s.KVSet(ctx, settingsKey, string(b))
}
