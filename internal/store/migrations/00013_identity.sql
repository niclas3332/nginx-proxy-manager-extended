-- +goose Up
CREATE TABLE oidc_links (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer TEXT NOT NULL, subject TEXT NOT NULL, label TEXT NOT NULL DEFAULT '',
    created_at BIGINT NOT NULL, last_login_at BIGINT NOT NULL DEFAULT 0, UNIQUE (issuer, subject));
CREATE TABLE oauth_clients (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, client_uri TEXT NOT NULL DEFAULT '',
    redirect_uris TEXT NOT NULL, created_at BIGINT NOT NULL, created_ip TEXT NOT NULL DEFAULT '',
    last_used_at BIGINT NOT NULL DEFAULT 0);
ALTER TABLE api_tokens ADD COLUMN kind TEXT NOT NULL DEFAULT 'api';
ALTER TABLE api_tokens ADD COLUMN oauth_client_id TEXT NOT NULL DEFAULT '';
CREATE TABLE oauth_tokens (
    id TEXT PRIMARY KEY, grant_id TEXT NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
    kind TEXT NOT NULL, secret_hash TEXT NOT NULL UNIQUE, resource TEXT NOT NULL,
    created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, used_at BIGINT NOT NULL DEFAULT 0);
CREATE INDEX oauth_tokens_grant ON oauth_tokens (grant_id);

-- +goose Down
DROP TABLE oauth_tokens;
ALTER TABLE api_tokens DROP COLUMN oauth_client_id;
ALTER TABLE api_tokens DROP COLUMN kind;
DROP TABLE oauth_clients;
DROP TABLE oidc_links;
