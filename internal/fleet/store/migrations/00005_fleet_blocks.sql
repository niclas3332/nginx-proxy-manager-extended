-- +goose Up
-- Fleet blocks (F6): blocks the controller applies on every instance. target is the blocked address or range, rule the
-- part of the copies' reason after fleet: (manual, a rule ID or honeypot:<domain>), source the instance that reported
-- an automatic block ('' = the controller), expires_at unix ms (0 = until unblocked).
CREATE TABLE fleet_blocks (
    id TEXT PRIMARY KEY, target TEXT NOT NULL UNIQUE, rule TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
    patterns TEXT NOT NULL DEFAULT '[]', source TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL,
    created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL
);

-- +goose Down
DROP TABLE fleet_blocks;
