package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
)

// InstallationIDKey is the kv key of the installation ID: a random ID made once per npme installation. npme writes it
// into the marks it leaves outside (the comment of the DNS records it keeps for a host), so two installations that
// share a DNS zone tell their records apart. Backups never carry it and a restore keeps the live value, so a backup
// restored on another machine never takes this installation's ID; fleet-reset does not touch it.
const InstallationIDKey = "installation.id"

// PreviousInstallationIDsKey is the kv key of the installation IDs of restored backups (JSON list, newest first, at
// most MaxPreviousInstallationIDs). A restore adds the IDs the backup names (its own and its previous ones), so the
// DNS records the old installation keeps for a host that is now one of this installation's hosts are taken over
// (disaster recovery on new hardware). Backups carry it only in their manifest; never in the YAML export.
const PreviousInstallationIDsKey = "installation.previous_ids"

// LANAddressesKey is the kv key of the LAN addresses set for this machine (update-lan-address-settings): they belong
// to the machine like the installation ID, so backups never carry them, a restore keeps the live value and the YAML
// export leaves them out.
const LANAddressesKey = "hosts.lan_addresses"

// MaxPreviousInstallationIDs is the most previous installation IDs kept.
const MaxPreviousInstallationIDs = 20

// PreviousInstallationIDs returns the installation IDs of restored backups (an unreadable value = none).
func (s *Store) PreviousInstallationIDs(ctx context.Context) ([]string, error) {
	v, ok, err := s.KVGet(ctx, PreviousInstallationIDsKey)
	if err != nil || !ok {
		return nil, err
	}
	return parseInstallationIDs(v), nil
}

// InstallationIDsTx returns the installation ID and the previous IDs stored in the database of q (nil when there is
// no ID yet): what a backup names in its manifest.
func InstallationIDsTx(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, rebind func(string) string) ([]string, error) {
	var id, prev string
	err := q.QueryRowContext(ctx, rebind("SELECT value FROM kv WHERE key = ?"), InstallationIDKey).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !validInstallationID(id) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	err = q.QueryRowContext(ctx, rebind("SELECT value FROM kv WHERE key = ?"), PreviousInstallationIDsKey).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return append([]string{id}, parseInstallationIDs(prev)...), nil
}

// MergePreviousInstallationIDs returns the kv value of the previous IDs after a restore: the restored backup's IDs
// (add, its own first) before the stored ones (stored = the current kv value, "" = none), without own (the live ID),
// without duplicates and invalid IDs, at most MaxPreviousInstallationIDs.
func MergePreviousInstallationIDs(stored, own string, add []string) string {
	var out []string
	for _, id := range append(slices.Clone(add), parseInstallationIDs(stored)...) {
		if id != own && validInstallationID(id) && !slices.Contains(out, id) && len(out) < MaxPreviousInstallationIDs {
			out = append(out, id)
		}
	}
	b, _ := json.Marshal(out)
	return string(b)
}

func parseInstallationIDs(v string) []string {
	var ids []string
	if v == "" || json.Unmarshal([]byte(v), &ids) != nil {
		return nil
	}
	return slices.DeleteFunc(ids, func(id string) bool { return !validInstallationID(id) })
}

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
