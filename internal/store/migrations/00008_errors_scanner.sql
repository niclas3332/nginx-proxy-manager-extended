-- +goose Up
CREATE TABLE error_incidents (
    id TEXT PRIMARY KEY, host_id TEXT NOT NULL, started_at BIGINT NOT NULL, ended_at BIGINT NOT NULL,  -- 0 = open
    peak_bp INTEGER NOT NULL, baseline_bp INTEGER NOT NULL, errors BIGINT NOT NULL, requests BIGINT NOT NULL,
    top_cause TEXT NOT NULL, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
);
CREATE INDEX error_incidents_host_idx ON error_incidents (host_id, started_at);
CREATE INDEX error_incidents_started_idx ON error_incidents (started_at, id);

CREATE TABLE scanner_blocks (
    id TEXT PRIMARY KEY, ip TEXT NOT NULL, reason TEXT NOT NULL, note TEXT NOT NULL,          -- reason auto | manual
    patterns_json TEXT NOT NULL, host_ids_json TEXT NOT NULL, hits INTEGER NOT NULL,
    created_at BIGINT NOT NULL, created_by TEXT NOT NULL, expires_at BIGINT NOT NULL,         -- 0 = until unblocked
    released_at BIGINT NOT NULL, released_by TEXT NOT NULL                                     -- 0 / '' = active
);
CREATE UNIQUE INDEX scanner_blocks_active_ip ON scanner_blocks (ip) WHERE released_at = 0;
CREATE INDEX scanner_blocks_ip_idx ON scanner_blocks (ip, created_at);
CREATE INDEX scanner_blocks_created_idx ON scanner_blocks (created_at, id);

-- +goose Down
DROP INDEX scanner_blocks_created_idx;
DROP INDEX scanner_blocks_ip_idx;
DROP INDEX scanner_blocks_active_ip;
DROP TABLE scanner_blocks;
DROP INDEX error_incidents_started_idx;
DROP INDEX error_incidents_host_idx;
DROP TABLE error_incidents;
