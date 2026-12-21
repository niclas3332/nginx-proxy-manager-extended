-- +goose Up
-- The instance ID of the source of a fleet block: an instance ID for a reported automatic block, 'local' for the
-- controller's own automatic block, '' for a block an admin made (the controller) and for blocks stored before.
ALTER TABLE fleet_blocks ADD COLUMN source_id TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE fleet_blocks DROP COLUMN source_id;
