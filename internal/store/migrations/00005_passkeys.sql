-- +goose Up
CREATE TABLE passkeys (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    rp_id TEXT NOT NULL,
    credential_id TEXT NOT NULL UNIQUE,   -- base64url (no padding) of the raw credential ID
    name TEXT NOT NULL,
    credential_json TEXT NOT NULL,        -- json.Marshal(webauthn.Credential): public key, sign count, flags
    created_at BIGINT NOT NULL,
    last_used_at BIGINT
);

CREATE INDEX passkeys_user_idx ON passkeys (user_id);
CREATE INDEX audit_log_target_idx ON audit_log (target_kind, target_id, ts);

-- +goose Down
DROP INDEX audit_log_target_idx;
DROP TABLE passkeys;
