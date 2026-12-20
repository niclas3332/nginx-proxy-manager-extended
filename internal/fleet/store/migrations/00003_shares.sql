-- +goose Up
CREATE TABLE fleet_shares (
    kind       TEXT NOT NULL,
    object_id  TEXT NOT NULL,
    mode       TEXT NOT NULL,
    instances  TEXT NOT NULL DEFAULT '[]',
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (kind, object_id)
);

-- +goose Down
DROP TABLE fleet_shares;
