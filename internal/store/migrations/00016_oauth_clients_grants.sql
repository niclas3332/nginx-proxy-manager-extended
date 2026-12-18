-- +goose Up
-- Pre-registered (confidential) OAuth clients: kind 'confidential' in oauth_clients.kind, SHA-256 of the client
-- secret here ('' for the public kinds dcr and cimd).
ALTER TABLE oauth_clients ADD COLUMN secret_hash TEXT NOT NULL DEFAULT '';
-- The redirect URI the admin approved for an OAuth grant (api_tokens of kind 'oauth').
ALTER TABLE api_tokens ADD COLUMN oauth_redirect_uri TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE api_tokens DROP COLUMN oauth_redirect_uri;
ALTER TABLE oauth_clients DROP COLUMN secret_hash;
