-- +goose Up
-- Fleet copies (reason fleet:<…>) carry the instance that made the fleet block: JSON {"instance_id", "instance_name",
-- "blocked_at"} (blocked_at unix ms), '' = not known (own blocks and copies made before this column).
ALTER TABLE scanner_blocks ADD COLUMN origin_json TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE scanner_blocks DROP COLUMN origin_json;
