-- +goose Up
CREATE TABLE uptime_monitors (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL, enabled INTEGER NOT NULL,
    host_id TEXT NOT NULL, managed TEXT NOT NULL,                        -- '' | http | tcp | passive
    interval_s INTEGER NOT NULL, timeout_s INTEGER NOT NULL, failure_threshold INTEGER NOT NULL,
    severity TEXT NOT NULL, config_json TEXT NOT NULL,
    state TEXT NOT NULL, state_since BIGINT NOT NULL, failures INTEGER NOT NULL,
    last_check_at BIGINT NOT NULL, last_ms INTEGER NOT NULL, last_error TEXT NOT NULL, cert_not_after BIGINT NOT NULL,
    created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
);
CREATE UNIQUE INDEX uptime_monitors_managed_idx ON uptime_monitors (host_id, managed) WHERE managed <> '';

CREATE TABLE uptime_results (
    monitor_id TEXT NOT NULL, ts BIGINT NOT NULL, ok INTEGER NOT NULL, state TEXT NOT NULL,   -- state up|down after the check
    ms INTEGER NOT NULL, status_code INTEGER NOT NULL, error TEXT NOT NULL,
    PRIMARY KEY (monitor_id, ts)
);
CREATE INDEX uptime_results_ts_idx ON uptime_results (ts);

CREATE TABLE uptime_hourly (
    monitor_id TEXT NOT NULL, hour BIGINT NOT NULL, checks INTEGER NOT NULL, failed INTEGER NOT NULL, down INTEGER NOT NULL,
    ms_sum BIGINT NOT NULL, ms_count INTEGER NOT NULL, ms_max INTEGER NOT NULL,
    PRIMARY KEY (monitor_id, hour)
);
CREATE INDEX uptime_hourly_hour_idx ON uptime_hourly (hour);

CREATE TABLE uptime_incidents (
    id TEXT PRIMARY KEY, monitor_id TEXT NOT NULL, started_at BIGINT NOT NULL, ended_at BIGINT NOT NULL,  -- 0 = open
    cause TEXT NOT NULL, notified INTEGER NOT NULL
);
CREATE INDEX uptime_incidents_monitor_idx ON uptime_incidents (monitor_id, started_at);
CREATE INDEX uptime_incidents_started_idx ON uptime_incidents (started_at, id);

CREATE TABLE status_pages (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, host_id TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL,
    history_days INTEGER NOT NULL, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
);
CREATE UNIQUE INDEX status_pages_host_idx ON status_pages (host_id) WHERE host_id <> '';

CREATE TABLE status_page_monitors (
    page_id TEXT NOT NULL REFERENCES status_pages(id) ON DELETE CASCADE,
    monitor_id TEXT NOT NULL REFERENCES uptime_monitors(id) ON DELETE CASCADE,
    label TEXT NOT NULL, position INTEGER NOT NULL, PRIMARY KEY (page_id, monitor_id)
);

-- +goose Down
DROP TABLE status_page_monitors;
DROP INDEX status_pages_host_idx;
DROP TABLE status_pages;
DROP INDEX uptime_incidents_started_idx;
DROP INDEX uptime_incidents_monitor_idx;
DROP TABLE uptime_incidents;
DROP INDEX uptime_hourly_hour_idx;
DROP TABLE uptime_hourly;
DROP INDEX uptime_results_ts_idx;
DROP TABLE uptime_results;
DROP INDEX uptime_monitors_managed_idx;
DROP TABLE uptime_monitors;
