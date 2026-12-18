-- +goose Up
ALTER TABLE hosts ADD COLUMN security_headers TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE hosts DROP COLUMN security_headers;
