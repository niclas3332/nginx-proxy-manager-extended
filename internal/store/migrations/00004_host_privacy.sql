-- +goose Up
ALTER TABLE hosts ADD COLUMN privacy TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE hosts DROP COLUMN privacy;
