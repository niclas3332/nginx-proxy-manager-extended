package analytics

import (
	"context"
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

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// fixChunk is the number of raw rows FixForwarded corrects per writer transaction (one UPDATE per row).
const fixChunk = 1000

// TrustRule is what the realip module of one host trusts: the proxy addresses and the header kind it reads the
// client address from (ForwardedCF or ForwardedXFF).
type TrustRule struct {
	Kind     string
	Prefixes []netip.Prefix // masked, sorted, without duplicates
}

// TrustRules maps host IDs to their rule. Hosts whose proxies are not trusted, or trusted through X-Real-IP (a value
// npme does not record), are missing.
type TrustRules map[string]TrustRule

// TrustRulesFromState derives the rules from the host state the way nginx renders real_ip: a host without its own
// profile list trusts every enabled profile, else the enabled profiles of its list; X-Forwarded-For wins over
// CF-Connecting-IP. Stream hosts are not tracked.
func TrustRulesFromState(st hosts.State) TrustRules {
	byID := make(map[string]hosts.ProxyProfile, len(st.Profiles))
	for _, p := range st.Profiles {
		byID[p.ID] = p
	}
	out := TrustRules{}
	for _, h := range st.Hosts {
		if h.Kind == hosts.KindStream {
			continue
		}
		var profiles []hosts.ProxyProfile
		if h.ProxyProfileIDs == nil {
			for _, p := range st.Profiles {
				if p.Enabled {
					profiles = append(profiles, p)
				}
			}
		} else {
			for _, id := range h.ProxyProfileIDs {
				if p, ok := byID[id]; ok && p.Enabled {
					profiles = append(profiles, p)
				}
			}
		}
		headers := map[string]bool{}
		var prefixes []netip.Prefix
		for _, p := range profiles {
			headers[p.Header] = true
			for _, c := range p.CIDRs {
				if pf, err := netip.ParsePrefix(c); err == nil {
					prefixes = append(prefixes, pf.Masked())
				}
			}
		}
		var kind string
		switch {
		case len(prefixes) == 0:
		case headers["X-Real-IP"] && len(headers) > 1: // nginx refuses this combination
		case headers["X-Forwarded-For"]:
			kind = ForwardedXFF
		case headers["CF-Connecting-IP"]:
			kind = ForwardedCF
		}
		if kind == "" {
			continue
		}
		slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
			if c := a.Addr().Compare(b.Addr()); c != 0 {
				return c
			}
			return a.Bits() - b.Bits()
		})
		out[h.ID] = TrustRule{Kind: kind, Prefixes: slices.Compact(prefixes)}
	}
	return out
}

// fingerprint is a stable text form of t, so a change can be detected.
func (t TrustRules) fingerprint() string {
	var b strings.Builder
	for _, id := range slices.Sorted(maps.Keys(t)) {
		r := t[id]
		b.WriteString(id + " " + r.Kind)
		for _, p := range r.Prefixes {
			b.WriteString(" " + p.String())
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// covers reports whether the stored ip of a row (a full address, or the /24 or /48 of a truncated one) is a proxy
// the rule trusts. A truncated address counts only when a trusted range holds its whole network: a narrower profile
// (such as one address) cannot tell which address of that network sent the request.
func (r TrustRule) covers(stored string) bool {
	if p, err := netip.ParsePrefix(stored); err == nil {
		for _, t := range r.Prefixes {
			if t.Bits() <= p.Bits() && t.Contains(p.Addr()) {
				return true
			}
		}
		return false
	}
	a, err := netip.ParseAddr(stored)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, t := range r.Prefixes {
		if t.Contains(a) {
			return true
		}
	}
	return false
}

// FixResult counts what FixForwarded changed.
type FixResult struct {
	Rows int64 // raw rows corrected
	Days int   // closed days whose visitors and top lists were computed again
}

// FixForwarded corrects the stored requests that came through a proxy no proxy profile trusted at the time and that
// rules trust now: ip becomes the client address the proxy named (fwd_ip, which got the same privacy treatment as
// ip), country, region, city and ASN come from lookup (the live GeoIP lookup; nil = none), the visitor hash is
// computed again while that UTC day's salt exists (else it stays), an address traffic class (remote, special, own) is
// made again from the client's address, and fwd_ip is cleared, so a second run changes nothing. Only rows of whole
// UTC days within raw_retention_days are corrected. Rows already rolled up move from their old country and traffic
// class to the new ones in the minute, hour and day rollups (minute and hour buckets that retention keeps);
// closed days are closed again afterwards (visitors and top lists). Every write runs through the writer in chunks of
// 1000 rows. It holds Lock, so retention, the day close and a history import's day close wait for it.
func (j *Jobs) FixForwarded(ctx context.Context, rules TrustRules, lookup func(netip.Addr) Geo) (FixResult, error) {
	var res FixResult
	if len(rules) == 0 {
		return res, nil
	}
	if err := j.LockContext(ctx); err != nil {
		return res, err
	}
	defer j.Unlock()
	// store the queued rows first, so the reader sees them
	if err := j.w.Exec(ctx, func(context.Context, *sql.Tx) error { return nil }); err != nil {
		return res, fmt.Errorf("fix forwarded: %w", err)
	}
	now := j.now().UnixMilli()
	from := alignUp(now-int64(j.settings().RawRetentionDays)*dayMS, dayMS)

	type combo struct{ host, ip, kind string }
	var combos []combo
	rs, err := j.db.R.QueryContext(ctx, j.db.Rebind(
		"SELECT host_id, ip, fwd_kind FROM an_requests WHERE fwd_ip <> '' AND ts >= ? GROUP BY host_id, ip, fwd_kind"), from)
	if err != nil {
		return res, fmt.Errorf("fix forwarded: %w", err)
	}
	for rs.Next() {
		var c combo
		if err := rs.Scan(&c.host, &c.ip, &c.kind); err != nil {
			_ = rs.Close()
			return res, fmt.Errorf("fix forwarded: %w", err)
		}
		if r, ok := rules[c.host]; ok && r.Kind == c.kind && r.covers(c.ip) {
			combos = append(combos, c)
		}
	}
	if err := errors.Join(rs.Err(), rs.Close()); err != nil {
		return res, fmt.Errorf("fix forwarded: %w", err)
	}

	f := &fixer{j: j, now: now, lookup: lookup, salts: map[int64][]byte{}, days: map[int64]bool{}}
	if j.own != nil {
		f.own = j.own()
	}
	for _, c := range combos {
		for {
			n, err := f.chunk(ctx, c.host, c.ip, c.kind, from)
			if err != nil {
				return res, fmt.Errorf("fix forwarded: %w", err)
			}
			res.Rows += int64(n)
			if n < fixChunk {
				break
			}
			if err := ctx.Err(); err != nil {
				return res, err
			}
		}
	}

	// visitors and top lists of closed days come from raw rows: compute the touched ones again
	if len(f.days) > 0 {
		var v string
		err := j.db.R.QueryRowContext(ctx, j.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), kvClosedDay).Scan(&v)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return res, fmt.Errorf("fix forwarded: read %s: %w", kvClosedDay, err)
		}
		if err == nil {
			closed, err := time.Parse(time.DateOnly, v)
			if err != nil {
				return res, fmt.Errorf("fix forwarded: %s: %w", kvClosedDay, err)
			}
			for _, day := range slices.Sorted(maps.Keys(f.days)) {
				if day > closed.UnixMilli() {
					break
				}
				if err := j.closeDay(ctx, time.UnixMilli(day).UTC(), true); err != nil {
					return res, fmt.Errorf("fix forwarded: close day %s: %w", time.UnixMilli(day).UTC().Format(time.DateOnly), err)
				}
				res.Days++
			}
		}
	}
	return res, nil
}

// fixer holds the state of one FixForwarded run.
type fixer struct {
	j       *Jobs
	now     int64
	lookup  func(netip.Addr) Geo
	salts   map[int64][]byte // UTC day start → salt; nil = deleted
	days    map[int64]bool   // UTC day starts of corrected rows
	pending []int64          // day starts of the chunk in progress, added to days after its commit
	own     []netip.Prefix   // own prefixes (traffic class of a corrected address)
}

type fixRow struct {
	id, ts, asn, visitor           int64
	state                          int
	traffic, newTraffic            int // the stored traffic class and the class of the corrected address
	ip, fwd, country, region, city string
	ua, domain                     string
	geo                            Geo
}

// chunk corrects up to fixChunk rows of one (host, proxy address, header kind) in one writer transaction and returns
// how many it changed.
func (f *fixer) chunk(ctx context.Context, host, ip, kind string, from int64) (int, error) {
	j := f.j
	var n int
	err := j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		f.pending = f.pending[:0]
		lastID, err := kvInt(ctx, j.db, tx, kvRollupLastID)
		if err != nil {
			return err
		}
		rs, err := tx.QueryContext(ctx, j.db.Rebind(`SELECT r.id, r.ts, r.ip_state, r.ip, r.fwd_ip, r.country, r.region, r.city, r.asn,
	r.visitor, COALESCE(a.ua, ''), COALESCE(d.name, ''), r.traffic
FROM an_requests r LEFT JOIN an_agents a ON a.id = r.agent_id LEFT JOIN an_domains d ON d.id = r.domain_id
WHERE r.host_id = ? AND r.ip = ? AND r.fwd_kind = ? AND r.fwd_ip <> '' AND r.ts >= ?
ORDER BY r.id LIMIT `+strconv.Itoa(fixChunk)), host, ip, kind, from)
		if err != nil {
			return err
		}
		var rows []fixRow
		for rs.Next() {
			var r fixRow
			if err := rs.Scan(&r.id, &r.ts, &r.state, &r.ip, &r.fwd, &r.country, &r.region, &r.city, &r.asn,
				&r.visitor, &r.ua, &r.domain, &r.traffic); err != nil {
				_ = rs.Close()
				return err
			}
			rows = append(rows, r)
		}
		if err := errors.Join(rs.Err(), rs.Close()); err != nil {
			return err
		}
		n = len(rows)
		if n == 0 {
			return nil
		}

		// the new values; rows whose country changes and that are rolled up move in the rollups
		var moved []any
		lo, hi := int64(0), int64(0)
		asns := map[int64]string{}
		for i := range rows {
			r := &rows[i]
			changed, err := f.correct(ctx, tx, r)
			if err != nil {
				return err
			}
			if changed && r.geo.ASN != 0 {
				asns[int64(r.geo.ASN)] = r.geo.ASNOrg
			}
			if r.id <= lastID && (r.geo.Country != r.country || r.newTraffic != r.traffic) {
				if len(moved) == 0 || r.ts < lo {
					lo = r.ts
				}
				hi = max(hi, r.ts)
				moved = append(moved, r.id)
			}
		}
		if err := f.moveRollups(ctx, tx, moved, lo, hi, true); err != nil {
			return err
		}
		st, err := tx.PrepareContext(ctx, j.db.Rebind(`UPDATE an_requests SET ip = ?, country = ?, region = ?, city = ?, asn = ?, visitor = ?,
	traffic = ?, fwd_ip = '', fwd_kind = '' WHERE id = ?`))
		if err != nil {
			return err
		}
		defer st.Close()
		for _, r := range rows {
			if _, err := st.ExecContext(ctx, r.ip, r.geo.Country, r.geo.Region, r.geo.City, int64(r.geo.ASN), r.visitor, r.newTraffic, r.id); err != nil {
				return err
			}
		}
		for _, asn := range slices.Sorted(maps.Keys(asns)) {
			if _, err := tx.ExecContext(ctx, j.db.Rebind(
				"INSERT INTO an_asns (asn, org) VALUES (?, ?) ON CONFLICT (asn) DO UPDATE SET org = excluded.org"), asn, asns[asn]); err != nil {
				return fmt.Errorf("asn: %w", err)
			}
		}
		return f.moveRollups(ctx, tx, moved, lo, hi, false)
	})
	if err != nil {
		return 0, err
	}
	for _, d := range f.pending {
		f.days[d] = true
	}
	f.pending = f.pending[:0]
	return n, nil
}

// correct sets r.ip, r.geo and r.visitor to the corrected values and reports whether it changed them. A row whose
// fwd_ip does not parse (or whose ip was cleared meanwhile) keeps its values; only its fwd_ip is cleared.
func (f *fixer) correct(ctx context.Context, tx *sql.Tx, r *fixRow) (bool, error) {
	r.geo = Geo{Country: r.country, Region: r.region, City: r.city, ASN: uint32(r.asn)}
	r.newTraffic = r.traffic
	var addr netip.Addr
	switch r.state {
	case 0:
		a, err := netip.ParseAddr(r.fwd)
		if err != nil {
			return false, nil
		}
		addr = a.Unmap()
		r.ip = addr.String()
	case 1:
		p, err := netip.ParsePrefix(r.fwd)
		if err != nil {
			return false, nil
		}
		addr, r.ip = p.Addr(), p.String() // the network address stands for the truncated one
	default:
		return false, nil
	}
	r.geo = Geo{}
	if f.lookup != nil {
		r.geo = cleanGeo(f.lookup(addr))
	}
	// the stored class came from the proxy's address: an address class (remote, special, own) is made again from the
	// client's address; check and honeypot do not depend on the address
	if r.traffic <= TrafficOwn {
		r.newTraffic = addrTraffic(addr, f.own)
	}
	day := alignDown(r.ts, dayMS)
	f.pending = append(f.pending, day)
	if r.state != 0 {
		return true, nil // the visitor hash was made from the full address, which is gone
	}
	salt, err := f.salt(ctx, tx, day)
	if err != nil {
		return false, err
	}
	if salt != nil {
		r.visitor = VisitorHash(salt, r.ip, r.ua, r.domain)
	}
	return true, nil
}

// salt returns the stored visitor salt of the UTC day starting at day, or nil when it was deleted (days before today).
func (f *fixer) salt(ctx context.Context, tx *sql.Tx, day int64) ([]byte, error) {
	if s, ok := f.salts[day]; ok {
		return s, nil
	}
	var v string
	err := tx.QueryRowContext(ctx, f.j.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), saltPrefix+utcDay(time.UnixMilli(day))).Scan(&v)
	var salt []byte
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, fmt.Errorf("read salt: %w", err)
	default:
		if salt, err = hex.DecodeString(v); err != nil {
			salt = nil
		}
	}
	f.salts[day] = salt
	return salt, nil
}

// moveRollups takes the rolled-up rows ids (ts in [lo, hi]) out of their rollup buckets (subtract, before the update)
// or adds them again (after it), so they move to their corrected country. Minute and hour buckets that retention
// already deleted are left alone; buckets that end up empty are deleted.
func (f *fixer) moveRollups(ctx context.Context, tx *sql.Tx, ids []any, lo, hi int64, subtract bool) error {
	if len(ids) == 0 {
		return nil
	}
	keep := map[string]int64{"an_rollup_minute": minuteKeep, "an_rollup_hour": hourKeep}
	for _, t := range rollupTables {
		minTS := int64(0)
		if k, ok := keep[t.table]; ok {
			minTS = alignUp(f.now-k, t.size)
		}
		where := "id IN (" + placeholders(len(ids)) + ") AND ts >= ?"
		args := append(slices.Clone(ids), minTS)
		if _, err := tx.ExecContext(ctx, f.j.db.Rebind(rollupWhereSQL(t.table, t.size, where, subtract)), args...); err != nil {
			return fmt.Errorf("move rollup %s: %w", t.table, err)
		}
		if subtract {
			if _, err := tx.ExecContext(ctx, f.j.db.Rebind("DELETE FROM "+t.table+" WHERE bucket >= ? AND bucket <= ? AND requests <= 0"),
				alignDown(lo, t.size), alignDown(hi, t.size)); err != nil {
				return fmt.Errorf("move rollup %s: %w", t.table, err)
			}
		}
	}
	return nil
}

// alignUp returns the start of the first bucket of size that starts at or after ms.
func alignUp(ms, size int64) int64 {
	if d := alignDown(ms, size); d < ms {
		return d + size
	}
	return ms
}
