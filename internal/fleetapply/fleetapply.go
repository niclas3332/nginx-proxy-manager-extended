package fleetapply

import (
	"context"
	"database/sql"
	"errors"
)

// ErrManaged: the object is a copy shared by the fleet controller; only the fleet apply changes it.
var ErrManaged = errors.New("shared by the fleet controller")

type applyKey struct{}

type commitFunc func(ctx context.Context, tx *sql.Tx, localID string) error

// WithApply marks ctx as the fleet apply: changes of copied certificates, DNS credentials and access lists are
// allowed. It drops a commit function set by WithCommit.
func WithApply(ctx context.Context) context.Context {
	return context.WithValue(ctx, applyKey{}, commitFunc(nil))
}

// WithCommit is WithApply plus fn, which runs inside the write transaction of the create, update or delete (after the
// object's own write, with the object's ID), so the object and its fleet_copies row commit together. With SQLite fn
// must only use tx.
func WithCommit(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx, localID string) error) context.Context {
	return context.WithValue(ctx, applyKey{}, commitFunc(fn))
}

// IsApply reports whether ctx is the fleet apply (WithApply or WithCommit).
func IsApply(ctx context.Context) bool {
	_, ok := ctx.Value(applyKey{}).(commitFunc)
	return ok
}

// Commit runs the commit function of ctx (if any) inside tx. Services call it after the object's own write.
func Commit(ctx context.Context, tx *sql.Tx, localID string) error {
	if fn, _ := ctx.Value(applyKey{}).(commitFunc); fn != nil {
		return fn(ctx, tx, localID)
	}
	return nil
}
