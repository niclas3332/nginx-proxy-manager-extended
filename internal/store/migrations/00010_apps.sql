-- +goose Up
CREATE TABLE apps (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, uid INTEGER NOT NULL UNIQUE,
    runtime_kind TEXT NOT NULL, runtime_version TEXT NOT NULL, config_json TEXT NOT NULL, env_sealed TEXT NOT NULL,   -- '' = no env
    port INTEGER NOT NULL, desired_state TEXT NOT NULL, stop_reason TEXT NOT NULL,
    active_version_id TEXT NOT NULL, previous_version_id TEXT NOT NULL, next_number INTEGER NOT NULL,   -- '' = none
    disk_bytes BIGINT NOT NULL, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
);
CREATE TABLE app_versions (
    id TEXT PRIMARY KEY, app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE, number INTEGER NOT NULL,
    source TEXT NOT NULL, source_ref TEXT NOT NULL, label TEXT NOT NULL, status TEXT NOT NULL, stage TEXT NOT NULL,
    error TEXT NOT NULL, files INTEGER NOT NULL, size_bytes BIGINT NOT NULL, archive_sha256 TEXT NOT NULL,
    build_started_at BIGINT NOT NULL, build_finished_at BIGINT NOT NULL, created_by TEXT NOT NULL,   -- 0 = never
    created_at BIGINT NOT NULL, activated_at BIGINT NOT NULL, UNIQUE (app_id, number)
);
CREATE TABLE app_metrics (
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE, ts BIGINT NOT NULL,
    rss_avg BIGINT NOT NULL, rss_max BIGINT NOT NULL, cpu_ratio_avg DOUBLE PRECISION NOT NULL, processes_max INTEGER NOT NULL,
    PRIMARY KEY (app_id, ts)
);
CREATE TABLE runtimes (
    kind TEXT NOT NULL, version TEXT NOT NULL, arch TEXT NOT NULL, status TEXT NOT NULL, error TEXT NOT NULL,
    size_bytes BIGINT NOT NULL, sha256 TEXT NOT NULL, source_url TEXT NOT NULL, installed_at BIGINT NOT NULL,
    PRIMARY KEY (kind, version)
);

-- +goose Down
DROP TABLE runtimes;
DROP TABLE app_metrics;
DROP TABLE app_versions;
DROP TABLE apps;
