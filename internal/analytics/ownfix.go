package analytics

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// kvOwnPrint holds the fingerprint of the own set the stored raw rows were last classified with (RelabelOwn), so a
	// restart with the same set changes nothing.
	kvOwnPrint = "own:fingerprint"
	// relabelChunk is the number of raw rows RelabelOwn reads per writer transaction.
	relabelChunk = 5000
	// relabelIPBatch is the number of addresses RelabelOwn looks for in one pass over the raw rows.
	relabelIPBatch = 500
	// ownDelay is the wait between a change of the own set and the relabel of stored requests: the own set is built in
	// steps at start (settings, scanner, fleet addresses, host name answers), and a burst of changes needs one run.
	ownDelay = time.Minute
)

// ownFingerprint is a stable text form (SHA-256, hex) of the own prefixes, so a change can be detected without storing
// the addresses.
func ownFingerprint(own []netip.Prefix) string {
	l := make([]string, 0, len(own))
	for _, p := range own {
		l = append(l, p.String())
	}
	slices.Sort(l)
	sum := sha256.Sum256([]byte(strings.Join(slices.Compact(l), "\n")))
	return hex.EncodeToString(sum[:])
}

// RelabelOwn makes the address traffic class (remote, special, own) of the stored requests match the own set again,
// so hiding own traffic works like a filter on data already stored. It does nothing when own is the set of the last
// run (an_kv own:fingerprint). Only raw rows of whole UTC days within raw_retention_days whose ip is still the full
// address are relabeled; check and honeypot rows keep their class. Rows that are rolled up move from their old class to
// the new one in the minute, hour and day rollups (minute and hour buckets that retention keeps); touched closed days
// are closed again (visitors and top lists). Rows whose address was truncated or cleared, and daily data older than raw
// retention, keep the class they were stored with. Every write runs through the writer in chunks of at most 5000 rows.
// It holds Lock, like FixForwarded.
func (j *Jobs) RelabelOwn(ctx context.Context, own []netip.Prefix) (FixResult, error) {
	var res FixResult
	fp := ownFingerprint(own)
	if err := j.LockContext(ctx); err != nil {
		return res, err
	}
	defer j.Unlock()
	// store the queued rows first, so the reader sees them
	if err := j.w.Exec(ctx, func(context.Context, *sql.Tx) error { return nil }); err != nil {
		return res, fmt.Errorf("relabel own traffic: %w", err)
	}
	var stored string
	err := j.db.R.QueryRowContext(ctx, j.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), kvOwnPrint).Scan(&stored)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return res, fmt.Errorf("relabel own traffic: read %s: %w", kvOwnPrint, err)
	}
	if stored == fp {
		return res, nil
	}
	now := j.now().UnixMilli()
	from := alignUp(now-int64(j.settings().RawRetentionDays)*dayMS, dayMS)

	// the addresses whose class differs from the stored one
	class := map[string]int{}
	rs, err := j.db.R.QueryContext(ctx, j.db.Rebind(
		"SELECT ip, traffic FROM an_requests WHERE ip_state = 0 AND traffic IN (?, ?, ?) AND ts >= ? GROUP BY ip, traffic"),
		TrafficRemote, TrafficSpecial, TrafficOwn, from)
	if err != nil {
		return res, fmt.Errorf("relabel own traffic: %w", err)
	}
	for rs.Next() {
		var ip string
		var traffic int
		if err := rs.Scan(&ip, &traffic); err != nil {
			_ = rs.Close()
			return res, fmt.Errorf("relabel own traffic: %w", err)
		}
		a, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		if c := addrTraffic(a, own); c != traffic {
			class[ip] = c
		}
	}
	if err := errors.Join(rs.Err(), rs.Close()); err != nil {
		return res, fmt.Errorf("relabel own traffic: %w", err)
	}

	f := &fixer{j: j, now: now, days: map[int64]bool{}}
	ips := slices.Sorted(maps.Keys(class))
	for len(ips) > 0 {
		batch := ips[:min(len(ips), relabelIPBatch)]
		ips = ips[len(batch):]
		after := int64(0)
		for {
			n, last, changed, err := f.relabelChunk(ctx, batch, class, from, after)
			if err != nil {
				return res, fmt.Errorf("relabel own traffic: %w", err)
			}
			res.Rows += changed
			if n < relabelChunk {
				break
			}
			after = last
			if err := ctx.Err(); err != nil {
				return res, err
			}
		}
	}
	if res.Days, err = j.recloseDays(ctx, f.days); err != nil {
		return res, fmt.Errorf("relabel own traffic: %w", err)
	}
	if err := j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error { return setKV(ctx, j.db, tx, kvOwnPrint, fp) }); err != nil {
		return res, fmt.Errorf("relabel own traffic: store %s: %w", kvOwnPrint, err)
	}
	return res, nil
}

// relabelChunk reads up to relabelChunk raw rows with id > after of the addresses ips in one writer transaction and
// sets their class to class[ip]. It returns how many rows it read, the last ID read and how many rows it changed.
func (f *fixer) relabelChunk(ctx context.Context, ips []string, class map[string]int, from, after int64) (n int, last, changed int64, err error) {
	j := f.j
	err = j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		n, last, changed = 0, after, 0
		f.pending = f.pending[:0]
		lastID, err := kvInt(ctx, j.db, tx, kvRollupLastID)
		if err != nil {
			return err
		}
		args := []any{after, from, TrafficRemote, TrafficSpecial, TrafficOwn}
		for _, ip := range ips {
			args = append(args, ip)
		}
		rs, err := tx.QueryContext(ctx, j.db.Rebind(`SELECT id, ts, ip, traffic FROM an_requests
WHERE id > ? AND ts >= ? AND ip_state = 0 AND traffic IN (?, ?, ?) AND ip IN (`+placeholders(len(ips))+`)
ORDER BY id LIMIT `+strconv.Itoa(relabelChunk)), args...)
		if err != nil {
			return err
		}
		byClass := map[int][]any{}
		var moved []any
		lo, hi := int64(0), int64(0)
		for rs.Next() {
			var id, ts int64
			var ip string
			var traffic int
			if err := rs.Scan(&id, &ts, &ip, &traffic); err != nil {
				_ = rs.Close()
				return err
			}
			n++
			last = id
			c, ok := class[ip]
			if !ok || c == traffic {
				continue
			}
			byClass[c] = append(byClass[c], id)
			changed++
			f.pending = append(f.pending, alignDown(ts, dayMS))
			if id <= lastID {
				if len(moved) == 0 || ts < lo {
					lo = ts
				}
				hi = max(hi, ts)
				moved = append(moved, id)
			}
		}
		if err := errors.Join(rs.Err(), rs.Close()); err != nil {
			return err
		}
		if changed == 0 {
			return nil
		}
		if err := f.moveRollups(ctx, tx, moved, lo, hi, true); err != nil {
			return err
		}
		for _, c := range slices.Sorted(maps.Keys(byClass)) {
			ids := byClass[c]
			if _, err := tx.ExecContext(ctx, j.db.Rebind("UPDATE an_requests SET traffic = ? WHERE id IN ("+placeholders(len(ids))+")"),
				append([]any{c}, ids...)...); err != nil {
				return err
			}
		}
		return f.moveRollups(ctx, tx, moved, lo, hi, false)
	})
	if err != nil {
		return 0, 0, 0, err
	}
	for _, d := range f.pending {
		f.days[d] = true
	}
	f.pending = f.pending[:0]
	return n, last, changed, nil
}

// recloseDays closes the closed days of days (UTC day starts) again: their visitors and top lists come from raw rows.
// It returns how many it closed.
func (j *Jobs) recloseDays(ctx context.Context, days map[int64]bool) (int, error) {
	if len(days) == 0 {
		return 0, nil
	}
	var v string
	err := j.db.R.QueryRowContext(ctx, j.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), kvClosedDay).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", kvClosedDay, err)
	}
	closed, err := time.Parse(time.DateOnly, v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", kvClosedDay, err)
	}
	n := 0
	for _, day := range slices.Sorted(maps.Keys(days)) {
		if day > closed.UnixMilli() {
			break
		}
		if err := j.closeDay(ctx, time.UnixMilli(day).UTC(), true); err != nil {
			return n, fmt.Errorf("close day %s: %w", time.UnixMilli(day).UTC().Format(time.DateOnly), err)
		}
		n++
	}
	return n, nil
}
