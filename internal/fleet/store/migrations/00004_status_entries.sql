-- +goose Up
-- Entries of status pages on this instance that list a monitor of another instance of the fleet. The status feeder
-- of the controller fills instance_id/monitor_id, the names, the public snapshot (JSON) and fetched_at.
CREATE TABLE fleet_status_entries (
    page_id       TEXT NOT NULL,
    position      INTEGER NOT NULL,
    instance_id   TEXT NOT NULL DEFAULT '',
    instance_name TEXT NOT NULL DEFAULT '',
    monitor_id    TEXT NOT NULL DEFAULT '',
    monitor_name  TEXT NOT NULL DEFAULT '',
    label         TEXT NOT NULL,
    snapshot      TEXT NOT NULL DEFAULT '',
    fetched_at    BIGINT NOT NULL DEFAULT 0,
    error         TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (page_id, position)
);

-- +goose Down
DROP TABLE fleet_status_entries;
