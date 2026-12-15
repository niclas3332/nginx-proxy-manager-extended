-- +goose Up
CREATE TABLE dns_credentials (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL,
    values_sealed TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE TABLE acme_accounts (
    id TEXT PRIMARY KEY,
    ca_url TEXT NOT NULL,
    email TEXT NOT NULL,
    key_sealed TEXT NOT NULL,
    registration_json TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    UNIQUE (ca_url, email)
);

CREATE TABLE certificates (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    domains_json TEXT NOT NULL,
    challenge TEXT NOT NULL,
    dns_credential_id TEXT NOT NULL,
    email TEXT NOT NULL,
    staging INTEGER NOT NULL,
    key_type TEXT NOT NULL,
    status TEXT NOT NULL,
    cert_pem TEXT NOT NULL,
    key_sealed TEXT NOT NULL,
    not_before BIGINT NOT NULL,
    not_after BIGINT NOT NULL,
    last_error TEXT NOT NULL,
    failures INTEGER NOT NULL,
    next_attempt_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

ALTER TABLE hosts ADD COLUMN certificate_id TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN tls_json TEXT NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE hosts DROP COLUMN tls_json;
ALTER TABLE hosts DROP COLUMN certificate_id;
DROP TABLE certificates;
DROP TABLE acme_accounts;
DROP TABLE dns_credentials;
