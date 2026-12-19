-- +goose Up
CREATE TABLE fleet_cache (
    instance_id TEXT NOT NULL,
    operation   TEXT NOT NULL,
    params_key  TEXT NOT NULL DEFAULT '',
    body        TEXT NOT NULL,
    etag        TEXT NOT NULL,
    fetched_at  BIGINT NOT NULL,
    PRIMARY KEY (instance_id, operation, params_key)
);

-- +goose Down
DROP TABLE fleet_cache;
