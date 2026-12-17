-- +goose Up
CREATE TABLE git_sources (
    id TEXT PRIMARY KEY, target_kind TEXT NOT NULL, target_id TEXT NOT NULL, enabled INTEGER NOT NULL,
    repo_url TEXT NOT NULL, auth_kind TEXT NOT NULL, ssh_key_sealed TEXT NOT NULL, ssh_public TEXT NOT NULL,
    token_username TEXT NOT NULL, token_sealed TEXT NOT NULL, host_key TEXT NOT NULL,
    branch TEXT NOT NULL, auto_deploy INTEGER NOT NULL, auto_install_runtime INTEGER NOT NULL,
    poll_interval_seconds INTEGER NOT NULL, webhook_id TEXT NOT NULL UNIQUE, webhook_secret_sealed TEXT NOT NULL,   -- '' = webhook off
    build_json TEXT NOT NULL, build_env_sealed TEXT NOT NULL, previews_json TEXT NOT NULL,
    build_uid INTEGER NOT NULL, next_number INTEGER NOT NULL,                                                     -- build_uid 0 = app source
    next_poll_at BIGINT NOT NULL, poll_now INTEGER NOT NULL, poll_failures INTEGER NOT NULL,
    last_poll_at BIGINT NOT NULL, last_poll_error TEXT NOT NULL, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
    UNIQUE (target_kind, target_id)
);
CREATE UNIQUE INDEX git_sources_build_uid ON git_sources (build_uid) WHERE build_uid > 0;
CREATE TABLE git_branches (
    source_id TEXT NOT NULL REFERENCES git_sources(id) ON DELETE CASCADE, branch TEXT NOT NULL,
    head_sha TEXT NOT NULL, built_sha TEXT NOT NULL, preview_slug TEXT NOT NULL, status TEXT NOT NULL,   -- status '' | 'skipped_limit' | 'gone'
    seen_at BIGINT NOT NULL, updated_at BIGINT NOT NULL, PRIMARY KEY (source_id, branch)
);
CREATE TABLE builds (
    id TEXT PRIMARY KEY, source_id TEXT NOT NULL REFERENCES git_sources(id) ON DELETE CASCADE,
    target_kind TEXT NOT NULL, target_id TEXT NOT NULL, number INTEGER NOT NULL,
    branch TEXT NOT NULL, preview_slug TEXT NOT NULL, commit_sha TEXT NOT NULL, commit_subject TEXT NOT NULL,
    commit_author TEXT NOT NULL, commit_time BIGINT NOT NULL, trigger TEXT NOT NULL,                      -- poll|webhook|manual|restart
    status TEXT NOT NULL, stage TEXT NOT NULL, error TEXT NOT NULL, plan_json TEXT NOT NULL, version_id TEXT NOT NULL,
    log_bytes BIGINT NOT NULL, created_by TEXT NOT NULL,
    queued_at BIGINT NOT NULL, started_at BIGINT NOT NULL, finished_at BIGINT NOT NULL, UNIQUE (source_id, number)
);
CREATE INDEX builds_status ON builds (status, queued_at);
CREATE TABLE site_previews (
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, slug TEXT NOT NULL, branch TEXT NOT NULL,
    version_id TEXT NOT NULL, updated_at BIGINT NOT NULL, PRIMARY KEY (site_id, slug)
);
-- Every app preview runs as its own uid from the app uid range (Ruling P14-U): unique across apps.uid and
-- app_previews.uid (the apps repo picks the smallest slot free in both tables under the apps service mutex).
CREATE TABLE app_previews (
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE, slug TEXT NOT NULL, branch TEXT NOT NULL,
    version_id TEXT NOT NULL, uid INTEGER NOT NULL UNIQUE, port INTEGER NOT NULL, updated_at BIGINT NOT NULL,
    PRIMARY KEY (app_id, slug)
);
ALTER TABLE site_versions ADD COLUMN preview_slug TEXT NOT NULL DEFAULT '';
ALTER TABLE app_versions ADD COLUMN preview_slug TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE app_versions DROP COLUMN preview_slug;
ALTER TABLE site_versions DROP COLUMN preview_slug;
DROP TABLE app_previews;
DROP TABLE site_previews;
DROP TABLE builds;
DROP TABLE git_branches;
DROP TABLE git_sources;
