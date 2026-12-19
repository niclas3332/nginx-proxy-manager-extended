// Package audit records security-relevant actions in the audit_log table.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	maxLimit = 500
)

// secretKeys are never stored in Details (matched case-insensitively, top level only).
var secretKeys = map[string]bool{"password": true, "secret": true, "token": true, "code": true}

type Entry struct {
	ID         string
	Time       time.Time
	ActorKind  string
	ActorID    string
	ActorLabel string
	IP         string
	Action     string
	TargetKind string
	TargetID   string
	Details    map[string]any
}

type Logger struct {
	s   *store.Store
	now func() time.Time
}

func NewLogger(s *store.Store, now func() time.Time) *Logger {
	return &Logger{s: s, now: now}
}

// Record stores one audit entry. For unauthenticated events pass an anonymous
// principal whose Label is the username that was tried.
func (l *Logger) Record(ctx context.Context, actor authz.Principal, ip, action, targetKind, targetID string, details map[string]any) error {
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	clean := make(map[string]any, len(details))
	for k, v := range details {
		if !secretKeys[strings.ToLower(k)] {
			clean[k] = v
		}
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return fmt.Errorf("marshal audit details: %w", err)
	}
	actorID := actor.UserID
	if actor.Kind == authz.PrincipalToken || actor.Kind == authz.PrincipalFleet {
		actorID = actor.TokenID
	}
	_, err = l.s.DB.ExecContext(ctx, l.s.Rebind(
		`INSERT INTO audit_log (id, ts, actor_kind, actor_id, actor_label, ip, action, target_kind, target_id, details_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		id.String(), l.now().UTC().UnixMilli(), string(actor.Kind), actorID, actor.Label, ip, action, targetKind, targetID, string(raw))
	if err != nil {
		return fmt.Errorf("insert audit entry: %w", err)
	}
	return nil
}

// Cursor is a position in the newest-first order (ts DESC, id DESC).
type Cursor struct {
	TS int64 // unix ms
	ID string
}

// CursorOf returns the cursor that points just after e.
func CursorOf(e Entry) Cursor { return Cursor{TS: e.Time.UnixMilli(), ID: e.ID} }

// String encodes the cursor as "<ts>.<id>".
func (c Cursor) String() string { return strconv.FormatInt(c.TS, 10) + "." + c.ID }

// ParseCursor decodes a cursor made by [Cursor.String].
func ParseCursor(s string) (Cursor, error) {
	tsText, id, ok := strings.Cut(s, ".")
	if !ok {
		return Cursor{}, errors.New("cursor has no separator")
	}
	ts, err := strconv.ParseInt(tsText, 10, 64)
	if err != nil || ts < 0 {
		return Cursor{}, errors.New("cursor time is not a number")
	}
	u, err := uuid.Parse(id)
	if err != nil {
		return Cursor{}, errors.New("cursor id is not a UUID")
	}
	// The stored IDs are canonical (lower case, dashes); a hand-made upper-case or braced form would compare wrong.
	return Cursor{TS: ts, ID: u.String()}, nil
}

// ListOptions filters Find. Empty strings and nil pointers mean no filter.
type ListOptions struct {
	Limit        int        // clamped to 1..500
	Before       *time.Time // only entries strictly older than this time
	After        *Cursor    // only entries after this position (next page)
	ActionPrefix string     // only actions that start with this text, e.g. "host."
	TargetKind   string
	TargetID     string
}

// List returns entries newest first. limit is clamped to 1..500; before, when
// set, only returns entries strictly older than that time.
func (l *Logger) List(ctx context.Context, limit int, before *time.Time) ([]Entry, error) {
	return l.Find(ctx, ListOptions{Limit: limit, Before: before})
}

// Find returns the entries that match o, newest first.
func (l *Logger) Find(ctx context.Context, o ListOptions) ([]Entry, error) {
	limit := min(max(o.Limit, 1), maxLimit)
	var (
		where []string
		args  []any
	)
	if o.Before != nil {
		where = append(where, `ts < ?`)
		args = append(args, o.Before.UTC().UnixMilli())
	}
	if o.After != nil {
		// Same-millisecond entries are ordered by id, so none is skipped.
		where = append(where, `(ts < ? OR (ts = ? AND id < ?))`)
		args = append(args, o.After.TS, o.After.TS, o.After.ID)
	}
	if o.ActionPrefix != "" {
		// SUBSTR instead of LIKE, so "_" and "%" in the prefix are plain text.
		where = append(where, `SUBSTR(action, 1, ?) = ?`)
		args = append(args, utf8.RuneCountInString(o.ActionPrefix), o.ActionPrefix)
	}
	if o.TargetKind != "" {
		where = append(where, `target_kind = ?`)
		args = append(args, o.TargetKind)
	}
	if o.TargetID != "" {
		where = append(where, `target_id = ?`)
		args = append(args, o.TargetID)
	}
	query := `SELECT id, ts, actor_kind, actor_id, actor_label, ip, action, target_kind, target_id, details_json FROM audit_log`
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, ` AND `)
	}
	query += ` ORDER BY ts DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := l.s.DB.QueryContext(ctx, l.s.Rebind(query), args...)
	if err != nil {
		return nil, fmt.Errorf("list audit entries: %w", err)
	}
	defer rows.Close()
	entries := []Entry{}
	for rows.Next() {
		var (
			e   Entry
			ts  int64
			raw string
		)
		if err := rows.Scan(&e.ID, &ts, &e.ActorKind, &e.ActorID, &e.ActorLabel, &e.IP, &e.Action, &e.TargetKind, &e.TargetID, &raw); err != nil {
			return nil, err
		}
		e.Time = time.UnixMilli(ts).UTC()
		if err := json.Unmarshal([]byte(raw), &e.Details); err != nil {
			return nil, fmt.Errorf("decode audit details: %w", err)
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}
