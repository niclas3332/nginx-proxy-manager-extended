-- +goose Up
CREATE TABLE sites (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, keep_versions INTEGER NOT NULL,
    active_version_id TEXT NOT NULL, previous_version_id TEXT NOT NULL,   -- '' = none
    next_number INTEGER NOT NULL, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
);
CREATE TABLE site_versions (
    id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    number INTEGER NOT NULL, source TEXT NOT NULL, source_ref TEXT NOT NULL, label TEXT NOT NULL,
    files INTEGER NOT NULL, size_bytes BIGINT NOT NULL, archive_sha256 TEXT NOT NULL,
    created_by TEXT NOT NULL, created_at BIGINT NOT NULL, activated_at BIGINT NOT NULL,   -- 0 = never
    UNIQUE (site_id, number)
);
CREATE TABLE site_release_sources (
    site_id TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL, repo TEXT NOT NULL, asset_name TEXT NOT NULL, interval_minutes INTEGER NOT NULL,
    auto_activate INTEGER NOT NULL, token_sealed TEXT NOT NULL,            -- '' = no token
    etag TEXT NOT NULL, last_check_at BIGINT NOT NULL, next_check_at BIGINT NOT NULL, last_result TEXT NOT NULL,
    deployed_key TEXT NOT NULL, failed_key TEXT NOT NULL, failures INTEGER NOT NULL, last_error TEXT NOT NULL,
    rate_limited_until BIGINT NOT NULL, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
);

-- +goose Down
DROP TABLE site_release_sources;
DROP TABLE site_versions;
DROP TABLE sites;
