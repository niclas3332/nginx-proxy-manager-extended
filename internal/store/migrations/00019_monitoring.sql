-- +goose Up
-- Sealed secrets of an uptime monitor (custom header values, basic auth password), AAD uptime_monitor:<id>.
ALTER TABLE uptime_monitors ADD COLUMN secrets_sealed TEXT NOT NULL DEFAULT '';
-- When an error spike reached its peak rate (peak_bp); 0 for incidents stored before this migration.
ALTER TABLE error_incidents ADD COLUMN peak_at BIGINT NOT NULL DEFAULT 0;
-- The token at the top of the chain of tokens that created this one (its own ID for a token created by a session).
ALTER TABLE api_tokens ADD COLUMN root_id TEXT NOT NULL DEFAULT '';
UPDATE api_tokens SET root_id = id;

-- +goose Down
ALTER TABLE api_tokens DROP COLUMN root_id;
ALTER TABLE error_incidents DROP COLUMN peak_at;
ALTER TABLE uptime_monitors DROP COLUMN secrets_sealed;
