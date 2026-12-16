-- +goose Up
CREATE TABLE an_kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE an_domains (id BIGINT PRIMARY KEY, name TEXT NOT NULL UNIQUE);
CREATE TABLE an_paths (id BIGINT PRIMARY KEY, hash BIGINT NOT NULL UNIQUE, path TEXT NOT NULL);
CREATE TABLE an_agents (id BIGINT PRIMARY KEY, hash BIGINT NOT NULL UNIQUE, ua TEXT NOT NULL, browser TEXT NOT NULL, os TEXT NOT NULL, device TEXT NOT NULL, bot SMALLINT NOT NULL);
CREATE TABLE an_referrers (id BIGINT PRIMARY KEY, hash BIGINT NOT NULL UNIQUE, url TEXT NOT NULL, domain TEXT NOT NULL);
CREATE TABLE an_asns (asn BIGINT PRIMARY KEY, org TEXT NOT NULL);
CREATE TABLE an_requests (
    id BIGINT PRIMARY KEY,
    ts BIGINT NOT NULL, host_id TEXT NOT NULL, domain_id BIGINT NOT NULL, method TEXT NOT NULL, path_id BIGINT NOT NULL, query TEXT NOT NULL,
    status INTEGER NOT NULL, proto TEXT NOT NULL, bytes_out BIGINT NOT NULL, bytes_in BIGINT NOT NULL, request_ms BIGINT NOT NULL, upstream_ms BIGINT NOT NULL,
    upstream_addr TEXT NOT NULL, upstream_status INTEGER NOT NULL, upstream_error SMALLINT NOT NULL, ip TEXT NOT NULL, ip_state SMALLINT NOT NULL, ip_anon_at BIGINT NOT NULL,
    country TEXT NOT NULL, region TEXT NOT NULL, city TEXT NOT NULL, asn BIGINT NOT NULL, agent_id BIGINT NOT NULL, referrer_id BIGINT NOT NULL, tls TEXT NOT NULL,
    cache TEXT NOT NULL, request_id TEXT NOT NULL, cf_ray TEXT NOT NULL, visitor BIGINT NOT NULL, bot SMALLINT NOT NULL
);
CREATE INDEX an_requests_ts ON an_requests (ts);
CREATE INDEX an_requests_host_ts ON an_requests (host_id, ts);
CREATE INDEX an_requests_ip_anon ON an_requests (ip_state, ip_anon_at);
CREATE TABLE an_rollup_minute (
    bucket BIGINT NOT NULL, host_id TEXT NOT NULL, domain_id BIGINT NOT NULL, country TEXT NOT NULL,
    status_class SMALLINT NOT NULL, bot SMALLINT NOT NULL, requests BIGINT NOT NULL, bytes_out BIGINT NOT NULL, bytes_in BIGINT NOT NULL,
    time_sum_ms BIGINT NOT NULL, upstream_errors BIGINT NOT NULL,
    PRIMARY KEY (bucket, host_id, domain_id, country, status_class, bot)
);
CREATE TABLE an_rollup_hour (
    bucket BIGINT NOT NULL, host_id TEXT NOT NULL, domain_id BIGINT NOT NULL, country TEXT NOT NULL,
    status_class SMALLINT NOT NULL, bot SMALLINT NOT NULL, requests BIGINT NOT NULL, bytes_out BIGINT NOT NULL, bytes_in BIGINT NOT NULL,
    time_sum_ms BIGINT NOT NULL, upstream_errors BIGINT NOT NULL,
    PRIMARY KEY (bucket, host_id, domain_id, country, status_class, bot)
);
CREATE TABLE an_rollup_day (
    bucket BIGINT NOT NULL, host_id TEXT NOT NULL, domain_id BIGINT NOT NULL, country TEXT NOT NULL,
    status_class SMALLINT NOT NULL, bot SMALLINT NOT NULL, requests BIGINT NOT NULL, bytes_out BIGINT NOT NULL, bytes_in BIGINT NOT NULL,
    time_sum_ms BIGINT NOT NULL, upstream_errors BIGINT NOT NULL,
    PRIMARY KEY (bucket, host_id, domain_id, country, status_class, bot)
);
CREATE TABLE an_visitors_day (
    day BIGINT NOT NULL, host_id TEXT NOT NULL, domain_id BIGINT NOT NULL, visitors BIGINT NOT NULL,
    PRIMARY KEY (day, host_id, domain_id)
);
CREATE TABLE an_top_day (
    day BIGINT NOT NULL, host_id TEXT NOT NULL, domain_id BIGINT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
    requests BIGINT NOT NULL, visitors BIGINT NOT NULL,
    PRIMARY KEY (day, host_id, domain_id, kind, key)
);

-- +goose Down
DROP TABLE an_top_day;
DROP TABLE an_visitors_day;
DROP TABLE an_rollup_day;
DROP TABLE an_rollup_hour;
DROP TABLE an_rollup_minute;
DROP TABLE an_requests;
DROP TABLE an_asns;
DROP TABLE an_referrers;
DROP TABLE an_agents;
DROP TABLE an_paths;
DROP TABLE an_domains;
DROP TABLE an_kv;
