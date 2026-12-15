package store

import (
	"context"
	"database/sql"
	"errors"
)

// KVGet returns the value for key; the bool is false when the key is missing.
func (s *Store) KVGet(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.DB.QueryRowContext(ctx, s.Rebind("SELECT value FROM kv WHERE key = ?"), key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// KVSet inserts or updates key.
func (s *Store) KVSet(ctx context.Context, key, value string) error {
	_, err := s.DB.ExecContext(ctx,
		s.Rebind("INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value"),
		key, value)
	return err
}
