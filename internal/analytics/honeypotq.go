package analytics

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Raw-row queries of the honeypot statistics (owner UX round 2026-12-21, item 27): the requests to the honeypot hosts,
// the addresses they caught, the first hit of each honeypot and what the caught addresses did on the real hosts.

// MaxHoneypotPairs bounds the (honeypot, address) pairs HoneypotRaw reads; more set HoneypotRaw.Sampled.
const MaxHoneypotPairs = 100000

// honeypotHit is the condition of a honeypot hit on rows r: not a 421 answer and not an ACME challenge (the scanner
// ignores both too).
const honeypotHit = "r.status <> 421 AND r.path_id NOT IN (SELECT id FROM an_paths WHERE path LIKE '/.well-known/acme-challenge/%')"

// CountryCount is a country (ISO code, "" = unknown) with its number of distinct addresses.
type CountryCount struct {
	Country   string
	Addresses int64
}

// HoneypotHostRaw are the raw numbers of one honeypot host: hits (every row), distinct stored addresses (the full
// address, or its /24 or /48 where the privacy level truncated it; rows without an address are not counted) and its
// countries by distinct addresses (all of them, largest first).
type HoneypotHostRaw struct {
	Hits, Addresses int64
	Countries       []CountryCount
}

// HoneypotAddr is a stored address (full, or truncated to its /24 or /48) that hit a honeypot: its country (of its rows, "" = unknown) and its hits on all
// honeypots.
type HoneypotAddr struct {
	Country string
	Hits    int64
}

// HoneypotRaw are the raw rows of the honeypot hosts in a range: per host (hosts without a row are missing) and the
// caught stored addresses of all of them (keys: the stored text, a full address or a truncated prefix). Sampled: more than MaxHoneypotPairs (host, address) pairs; the first ones in
// address order were read.
type HoneypotRaw struct {
	Hosts   map[string]*HoneypotHostRaw
	Addrs   map[string]*HoneypotAddr
	Hits    int64
	Sampled bool
}

// HoneypotRaw reads the rows of the honeypot hosts ids in [from, to) (raw rows only: a from before the raw retention
// returns ErrOutsideRawRetention).
func (q *Query) HoneypotRaw(ctx context.Context, ids []string, from, to time.Time) (HoneypotRaw, error) {
	out := HoneypotRaw{Hosts: map[string]*HoneypotHostRaw{}, Addrs: map[string]*HoneypotAddr{}}
	if !q.inRaw(from) {
		return out, fmt.Errorf("%w: honeypot numbers need raw rows", ErrOutsideRawRetention)
	}
	if len(ids) == 0 || !from.Before(to) {
		return out, nil
	}
	base := `FROM an_requests r WHERE r.ts >= ? AND r.ts < ? AND r.host_id IN (` + placeholders(len(ids)) + `) AND ` + honeypotHit
	args := append([]any{from.UnixMilli(), to.UnixMilli()}, anySlice(ids)...)
	host := func(id string) *HoneypotHostRaw {
		h := out.Hosts[id]
		if h == nil {
			h = &HoneypotHostRaw{Countries: []CountryCount{}}
			out.Hosts[id] = h
		}
		return h
	}
	countries := map[string]map[string]int64{}
	err := q.run(ctx, func(ctx context.Context) error {
		err := q.each(ctx, `SELECT r.host_id, COUNT(*) `+base+` GROUP BY r.host_id`, args, func(rs *sql.Rows) error {
			var id string
			var n int64
			if err := rs.Scan(&id, &n); err != nil {
				return err
			}
			host(id).Hits = n
			out.Hits += n
			return nil
		})
		if err != nil {
			return fmt.Errorf("honeypot hits: %w", err)
		}
		pairs := 0
		err = q.each(ctx, `SELECT r.host_id, r.ip, MAX(r.country), COUNT(*) `+base+` AND r.ip_state < 2 GROUP BY r.host_id, r.ip ORDER BY 2, 1 LIMIT `+
			strconv.Itoa(MaxHoneypotPairs+1), args, func(rs *sql.Rows) error {
			var id, ip, country string
			var n int64
			if err := rs.Scan(&id, &ip, &country, &n); err != nil {
				return err
			}
			if pairs == MaxHoneypotPairs {
				out.Sampled = true
				return nil
			}
			pairs++
			host(id).Addresses++
			if countries[id] == nil {
				countries[id] = map[string]int64{}
			}
			countries[id][country]++
			a := out.Addrs[ip]
			if a == nil {
				a = &HoneypotAddr{}
				out.Addrs[ip] = a
			}
			a.Hits += n
			if a.Country == "" {
				a.Country = country
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("honeypot addresses: %w", err)
		}
		return nil
	})
	if err != nil {
		return HoneypotRaw{}, err
	}
	for id, m := range countries {
		host(id).Countries = SortCountries(m)
	}
	return out, nil
}

// SortCountries turns country → addresses into a list, most addresses first, then by code.
func SortCountries(m map[string]int64) []CountryCount {
	out := make([]CountryCount, 0, len(m))
	for _, c := range slices.Sorted(maps.Keys(m)) {
		out = append(out, CountryCount{Country: c, Addresses: m[c]})
	}
	slices.SortStableFunc(out, func(a, b CountryCount) int { return cmp.Compare(b.Addresses, a.Addresses) })
	return out
}

// FirstHit is the first hit of a honeypot host at or after its creation: At (unix ms, 0 = none known) and Hourly when
// it comes from the hour rollups (the host is older than the raw retention; precision one hour, ACME challenges and
// 421 answers included).
type FirstHit struct {
	At     int64
	Hourly bool
}

// FirstHits returns the first hit of every honeypot host of created (host ID → creation, unix ms) at or after its
// creation, from the raw rows; a host created before the raw retention takes its first hour bucket in the hour
// rollups when that is earlier than the raw rows reach.
func (q *Query) FirstHits(ctx context.Context, created map[string]int64) (map[string]FirstHit, error) {
	out := map[string]FirstHit{}
	rawStart := q.rawStart()
	err := q.run(ctx, func(ctx context.Context) error {
		for _, id := range slices.Sorted(maps.Keys(created)) {
			at := created[id]
			var raw sql.NullInt64
			if err := q.db.R.QueryRowContext(ctx, q.db.Rebind(`SELECT MIN(r.ts) FROM an_requests r WHERE r.host_id = ? AND r.ts >= ? AND `+honeypotHit),
				id, at).Scan(&raw); err != nil {
				return fmt.Errorf("honeypot first hit: %w", err)
			}
			fh := FirstHit{At: raw.Int64}
			if at < rawStart {
				var hour sql.NullInt64
				if err := q.db.R.QueryRowContext(ctx, q.db.Rebind(`SELECT MIN(bucket) FROM an_rollup_hour WHERE host_id = ? AND bucket >= ?`),
					id, alignDown(at, time.Hour.Milliseconds())).Scan(&hour); err != nil {
					return fmt.Errorf("honeypot first hit: %w", err)
				}
				if hour.Valid && hour.Int64 < rawStart && (fh.At == 0 || hour.Int64 < fh.At) {
					fh = FirstHit{At: max(hour.Int64, at), Hourly: true}
				}
			}
			if fh.At != 0 {
				out[id] = fh
			}
		}
		return nil
	})
	return out, err
}

// RealActivity is what a blocked address did on the real hosts (every host except the honeypots and the default
// server) in the range: its first request there (unix ms, 0 = none) and its refused requests there at or after its
// block (the requests the block saved).
type RealActivity struct {
	First, Saved int64
}

// RealActivity returns the activity on the real hosts in [from, to) of every full address of blocked (address → its
// block, unix ms); honeypots are the honeypot host IDs. Addresses without a request there are missing. The lookups run
// in chunks of 500 addresses.
func (q *Query) RealActivity(ctx context.Context, honeypots []string, blocked map[string]int64, from, to time.Time) (map[string]RealActivity, error) {
	out := map[string]RealActivity{}
	if len(blocked) == 0 || !from.Before(to) {
		return out, nil
	}
	realCond := `r.ts >= ? AND r.ts < ? AND r.ip_state = 0 AND r.host_id <> ''`
	realArgs := []any{from.UnixMilli(), to.UnixMilli()}
	if len(honeypots) > 0 {
		realCond += ` AND r.host_id NOT IN (` + placeholders(len(honeypots)) + `)`
		realArgs = append(realArgs, anySlice(honeypots)...)
	}
	ips := slices.Sorted(maps.Keys(blocked))
	err := q.run(ctx, func(ctx context.Context) error {
		for chunk := range slices.Chunk(ips, 500) {
			args := append(slices.Clone(realArgs), anySlice(chunk)...)
			err := q.each(ctx, `SELECT r.ip, MIN(r.ts) FROM an_requests r WHERE `+realCond+` AND r.ip IN (`+placeholders(len(chunk))+`) GROUP BY r.ip`, args,
				func(rs *sql.Rows) error {
					var ip string
					var first int64
					if err := rs.Scan(&ip, &first); err != nil {
						return err
					}
					a := out[ip]
					a.First = first
					out[ip] = a
					return nil
				})
			if err != nil {
				return fmt.Errorf("honeypot real hosts: %w", err)
			}
			conds := make([]string, len(chunk))
			args = slices.Clone(realArgs)
			for i, ip := range chunk {
				conds[i] = "(r.ip = ? AND r.ts >= ?)"
				args = append(args, ip, blocked[ip])
			}
			err = q.each(ctx, `SELECT r.ip, COUNT(*) FROM an_requests r WHERE `+realCond+` AND r.blocked > 0 AND (`+strings.Join(conds, " OR ")+`) GROUP BY r.ip`, args,
				func(rs *sql.Rows) error {
					var ip string
					var n int64
					if err := rs.Scan(&ip, &n); err != nil {
						return err
					}
					a := out[ip]
					a.Saved = n
					out[ip] = a
					return nil
				})
			if err != nil {
				return fmt.Errorf("honeypot saved requests: %w", err)
			}
		}
		return nil
	})
	return out, err
}
