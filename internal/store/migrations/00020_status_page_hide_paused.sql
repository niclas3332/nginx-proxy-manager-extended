-- +goose Up
-- 1 = the public status page leaves out monitors that are paused when the page is built.
ALTER TABLE status_pages ADD COLUMN hide_paused INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE status_pages DROP COLUMN hide_paused;
