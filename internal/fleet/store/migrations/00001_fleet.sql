-- +goose Up
CREATE TABLE fleet_instances (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    url          TEXT NOT NULL,
    host_key     TEXT NOT NULL,
    priority     INTEGER NOT NULL,
    created_at   BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL DEFAULT 0,
    version      TEXT NOT NULL DEFAULT ''
);

CREATE TABLE fleet_copies (
    kind      TEXT NOT NULL,
    origin_id TEXT NOT NULL,
    local_id  TEXT NOT NULL,
    hash      TEXT NOT NULL,
    PRIMARY KEY (kind, origin_id)
);
CREATE UNIQUE INDEX fleet_copies_local ON fleet_copies (kind, local_id);

-- +goose Down
DROP INDEX fleet_copies_local;
DROP TABLE fleet_copies;
DROP TABLE fleet_instances;
