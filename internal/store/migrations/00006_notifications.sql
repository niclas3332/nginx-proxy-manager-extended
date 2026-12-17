-- +goose Up
CREATE TABLE notify_channels (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, type TEXT NOT NULL, enabled INTEGER NOT NULL,
    config_json TEXT NOT NULL, secrets_sealed TEXT NOT NULL,          -- '' when the type has no secrets
    last_success_at BIGINT NOT NULL, last_error TEXT NOT NULL, last_error_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
);

CREATE TABLE notify_push_subscriptions (
    id TEXT PRIMARY KEY, channel_id TEXT NOT NULL REFERENCES notify_channels(id) ON DELETE CASCADE,
    label TEXT NOT NULL, endpoint_host TEXT NOT NULL, endpoint_hash TEXT NOT NULL UNIQUE,
    sealed TEXT NOT NULL,                                              -- {endpoint,p256dh,auth}, AAD notify_push:<id>
    created_at BIGINT NOT NULL, last_success_at BIGINT NOT NULL
);

CREATE TABLE notify_rules (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL,
    event_types_json TEXT NOT NULL, host_ids_json TEXT NOT NULL, repeat_minutes INTEGER NOT NULL,
    quiet_start TEXT NOT NULL, quiet_end TEXT NOT NULL, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
);

CREATE TABLE notify_rule_channels (
    rule_id TEXT NOT NULL REFERENCES notify_rules(id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL REFERENCES notify_channels(id),
    PRIMARY KEY (rule_id, channel_id)
);

CREATE TABLE notify_events (
    id TEXT PRIMARY KEY, ts BIGINT NOT NULL, type TEXT NOT NULL, severity TEXT NOT NULL, event_key TEXT NOT NULL,
    title TEXT NOT NULL, message TEXT NOT NULL, host_ids_json TEXT NOT NULL, fields_json TEXT NOT NULL, path TEXT NOT NULL
);
CREATE INDEX notify_events_ts_idx ON notify_events (ts, id);

CREATE TABLE notify_deliveries (
    id TEXT PRIMARY KEY, event_id TEXT NOT NULL REFERENCES notify_events(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL, rule_name TEXT NOT NULL, channel_id TEXT NOT NULL, channel_name TEXT NOT NULL, channel_type TEXT NOT NULL,
    status TEXT NOT NULL, reason TEXT NOT NULL, attempts INTEGER NOT NULL, next_attempt_at BIGINT NOT NULL,
    last_error TEXT NOT NULL, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
);
CREATE INDEX notify_deliveries_due_idx ON notify_deliveries (status, next_attempt_at);
CREATE INDEX notify_deliveries_event_idx ON notify_deliveries (event_id);

CREATE TABLE notify_dedup (
    rule_id TEXT NOT NULL, event_type TEXT NOT NULL, event_key TEXT NOT NULL, last_sent_at BIGINT NOT NULL,
    PRIMARY KEY (rule_id, event_type, event_key)
);

CREATE TABLE login_ips (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, ip_key TEXT NOT NULL,
    first_seen_at BIGINT NOT NULL, last_seen_at BIGINT NOT NULL, PRIMARY KEY (user_id, ip_key)
);

-- +goose Down
DROP TABLE login_ips;
DROP TABLE notify_dedup;
DROP INDEX notify_deliveries_event_idx;
DROP INDEX notify_deliveries_due_idx;
DROP TABLE notify_deliveries;
DROP INDEX notify_events_ts_idx;
DROP TABLE notify_events;
DROP TABLE notify_rule_channels;
DROP TABLE notify_rules;
DROP TABLE notify_push_subscriptions;
DROP TABLE notify_channels;
