-- +goose Up
ALTER TABLE dns_credentials ADD COLUMN check_state TEXT NOT NULL DEFAULT 'untested';
ALTER TABLE dns_credentials ADD COLUMN checked_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE dns_credentials ADD COLUMN check_error TEXT NOT NULL DEFAULT '';
ALTER TABLE dns_credentials ADD COLUMN check_domain TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE dns_credentials DROP COLUMN check_domain;
ALTER TABLE dns_credentials DROP COLUMN check_error;
ALTER TABLE dns_credentials DROP COLUMN checked_at;
ALTER TABLE dns_credentials DROP COLUMN check_state;
