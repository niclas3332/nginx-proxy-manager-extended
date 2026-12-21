package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
)

// InstallationIDKey is the kv key of the installation ID: a random ID made once per npme installation. npme writes it
// into the marks it leaves outside (the comment of the DNS records it keeps for a host), so two installations that
// share a DNS zone tell their records apart. Backups never carry it and a restore keeps the live value, so a backup
// restored on another machine never takes this installation's ID; fleet-reset does not touch it.
const InstallationIDKey = "installation.id"

// InstallationID returns the installation ID (16 lowercase hex characters) and creates it on the first call. A stored
// value that is not such an ID is replaced.
func (s *Store) InstallationID(ctx context.Context) (string, error) {
	v, ok, err := s.KVGet(ctx, InstallationIDKey)
	if err != nil {
		return "", err
	}
	if ok && validInstallationID(v) {
		return v, nil
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	if ok {
		return id, s.KVSet(ctx, InstallationIDKey, id)
	}
	// a second process (or caller) that creates it at the same time: the first insert wins, both read it back
	if _, err := s.DB.ExecContext(ctx, s.Rebind("INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT (key) DO NOTHING"),
		InstallationIDKey, id); err != nil {
		return "", err
	}
	v, _, err = s.KVGet(ctx, InstallationIDKey)
	return v, err
}

func validInstallationID(v string) bool {
	if len(v) != 16 {
		return false
	}
	for _, r := range v {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
