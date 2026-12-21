package analytics

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// Raw-row queries of the Threats page (F6 Task 20): addresses with rule hits or refused requests, the address profile.
// Addresses are full IPs only (ip_state 0): truncated and missing IPs are no address.

// MaxThreatAddrs is the number of detected addresses ThreatRaw returns (the address-level funnel joins them in Go).
const MaxThreatAddrs = 50000

// threatOnly is the condition of the threat top lists: refused or with a rule hit.
const threatOnly = "(r.blocked > 0 OR r.rule > 0)"

// ThreatRaw are the raw-row numbers of a range: distinct full addresses, those with a refused request, distinct
// addresses per per-request rule, the detected addresses (a rule hit) with their first hit, and the top ASNs, paths and
// user agents of the refused or rule-hit requests.
type ThreatRaw struct {
	Addresses, RejectedAddresses, DetectedAddresses int64
	DetectedByRule                                  map[string]int64
	// Detected maps an address with a rule hit to its first hit (unix ms), at most MaxThreatAddrs (the earliest
	// first hits); DetectedSampled reports that more exist.
	Detected                map[string]int64
	DetectedSampled         bool
	ASNs, Paths, UserAgents []TopItem
}

// ThreatRaw answers the raw-row part of the Threats page for f; limit is the length of the top lists (1..100). A range
// starting before the raw retention returns ErrOutsideRawRetention.
func (q *Query) ThreatRaw(ctx context.Context, f Filter, limit int) (ThreatRaw, error) {
	if err := f.validate(); err != nil {
		return ThreatRaw{}, err
	}
	if !q.inRaw(f.From) {
		return ThreatRaw{}, fmt.Errorf("%w: address numbers need raw rows", ErrOutsideRawRetention)
	}
	out := ThreatRaw{DetectedByRule: map[string]int64{}, Detected: map[string]int64{}}
	err := q.run(ctx, func(ctx context.Context) error {
		w := q.newWhere()
		rawScope(&w, f, "r.", f.From.UnixMilli(), f.To.UnixMilli())
		w.add("r.ip_state = 0")
		if err := q.db.R.QueryRowContext(ctx, q.db.Rebind(`SELECT COUNT(DISTINCT r.ip), COUNT(DISTINCT CASE WHEN r.blocked > 0 THEN r.ip END),
	COUNT(DISTINCT CASE WHEN r.rule > 0 THEN r.ip END) FROM an_requests r WHERE `+w.String()), w.args...).Scan(
			&out.Addresses, &out.RejectedAddresses, &out.DetectedAddresses); err != nil {
			return fmt.Errorf("threat addresses: %w", err)
		}
		err := q.each(ctx, `SELECT r.rule, COUNT(DISTINCT r.ip) FROM an_requests r WHERE `+w.String()+` AND r.rule > 0 GROUP BY r.rule`, w.args,
			func(rs *sql.Rows) error {
				var rule int
				var n int64
				if err := rs.Scan(&rule, &n); err != nil {
					return err
				}
				if name := RuleName(rule); name != "" {
					out.DetectedByRule[name] += n
				}
				return nil
			})
		if err != nil {
			return fmt.Errorf("threat rules: %w", err)
		}
		err = q.each(ctx, `SELECT r.ip, MIN(r.ts) FROM an_requests r WHERE `+w.String()+` AND r.rule > 0 GROUP BY r.ip ORDER BY 2, 1 LIMIT `+
			strconv.Itoa(MaxThreatAddrs+1), w.args, func(rs *sql.Rows) error {
			var ip string
			var first int64
			if err := rs.Scan(&ip, &first); err != nil {
				return err
			}
			if len(out.Detected) == MaxThreatAddrs {
				out.DetectedSampled = true
				return nil
			}
			out.Detected[ip] = first
			return nil
		})
		if err != nil {
			return fmt.Errorf("threat detected: %w", err)
		}
		for _, x := range []struct {
			dim string
			dst *[]TopItem
		}{{"asns", &out.ASNs}, {"paths", &out.Paths}, {"user_agents", &out.UserAgents}} {
			if *x.dst, err = q.rawTopWhere(ctx, f, x.dim, limit, "", threatOnly); err != nil {
				return err
			}
		}
		return q.asnLabels(ctx, out.ASNs)
	})
	if err != nil {
		return ThreatRaw{}, err
	}
	return out, nil
}

// ThreatAddr is one full address of ThreatAddrs: its requests, refused requests, rule hits, last request (unix ms)
// and the request rules it hit.
type ThreatAddr struct {
	IP                          string
	Requests, Refused, RuleHits int64
	LastSeen                    int64
	Rules                       []string
}

// ThreatAddrs returns up to limit (≥ 1) full addresses of f's raw rows: the refused or rule-hit ones first (most
// refused requests plus rule hits first), then the others by requests; more reports that more exist. A range starting
// before the raw retention returns ErrOutsideRawRetention.
func (q *Query) ThreatAddrs(ctx context.Context, f Filter, limit int) (list []ThreatAddr, more bool, err error) {
	if err := f.validate(); err != nil {
		return nil, false, err
	}
	if limit < 1 {
		return nil, false, fmt.Errorf("threat addresses: limit %d", limit)
	}
	if !q.inRaw(f.From) {
		return nil, false, fmt.Errorf("%w: address numbers need raw rows", ErrOutsideRawRetention)
	}
	list = []ThreatAddr{}
	err = q.run(ctx, func(ctx context.Context) error {
		w := q.newWhere()
		rawScope(&w, f, "r.", f.From.UnixMilli(), f.To.UnixMilli())
		w.add("r.ip_state = 0")
		rej, hits := "SUM(CASE WHEN r.blocked > 0 THEN 1 ELSE 0 END)", "SUM(CASE WHEN r.rule > 0 THEN 1 ELSE 0 END)"
		cols := ""
		for c := 1; c < len(ruleNames); c++ {
			cols += ", MAX(CASE WHEN r.rule = " + strconv.Itoa(c) + " THEN 1 ELSE 0 END)"
		}
		return q.each(ctx, `SELECT r.ip, COUNT(*), `+rej+`, `+hits+`, MAX(r.ts)`+cols+` FROM an_requests r WHERE `+w.String()+
			` GROUP BY r.ip ORDER BY `+rej+` + `+hits+` DESC, COUNT(*) DESC, 1 LIMIT `+strconv.Itoa(limit+1), w.args, func(rs *sql.Rows) error {
			if len(list) == limit {
				more = true
				return nil
			}
			var a ThreatAddr
			flags := make([]int, len(ruleNames)-1)
			dst := []any{&a.IP, &a.Requests, &a.Refused, &a.RuleHits, &a.LastSeen}
			for i := range flags {
				dst = append(dst, &flags[i])
			}
			if err := rs.Scan(dst...); err != nil {
				return err
			}
			for i, on := range flags {
				if on > 0 {
					a.Rules = append(a.Rules, ruleNames[i+1])
				}
			}
			list = append(list, a)
			return nil
		})
	})
	if err != nil {
		return nil, false, fmt.Errorf("threat address set: %w", err)
	}
	return list, more, nil
}

// AddrRow is one full address of Addresses.
type AddrRow struct {
	IP                           string
	Requests, Rejected, RuleHits int64
	FirstSeen, LastSeen          int64
	Country                      string
	ASN                          int64
	ASNOrg                       string
}

// Addresses returns up to limit (1..500) full addresses of f's raw rows that were refused or hit a rule, ordered by
// refused requests plus rule hits, then requests. A range starting before the raw retention returns
// ErrOutsideRawRetention.
func (q *Query) Addresses(ctx context.Context, f Filter, limit int) ([]AddrRow, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	if limit < 1 || limit > requestsMax {
		return nil, fmt.Errorf("addresses: limit %d outside 1..%d", limit, requestsMax)
	}
	if !q.inRaw(f.From) {
		return nil, fmt.Errorf("%w: addresses need raw rows", ErrOutsideRawRetention)
	}
	out := []AddrRow{}
	err := q.run(ctx, func(ctx context.Context) error {
		w := q.newWhere()
		rawScope(&w, f, "r.", f.From.UnixMilli(), f.To.UnixMilli())
		w.add("r.ip_state = 0")
		rej, hits := "SUM(CASE WHEN r.blocked > 0 THEN 1 ELSE 0 END)", "SUM(CASE WHEN r.rule > 0 THEN 1 ELSE 0 END)"
		err := q.each(ctx, `SELECT r.ip, COUNT(*), `+rej+`, `+hits+`, MIN(r.ts), MAX(r.ts), MAX(r.country), MAX(r.asn), COALESCE(MAX(s.org), '')
FROM an_requests r LEFT JOIN an_asns s ON s.asn = r.asn WHERE `+w.String()+` GROUP BY r.ip HAVING `+rej+` + `+hits+` > 0
ORDER BY `+rej+` + `+hits+` DESC, COUNT(*) DESC, 1 LIMIT `+strconv.Itoa(limit), w.args, func(rs *sql.Rows) error {
			var a AddrRow
			if err := rs.Scan(&a.IP, &a.Requests, &a.Rejected, &a.RuleHits, &a.FirstSeen, &a.LastSeen, &a.Country, &a.ASN, &a.ASNOrg); err != nil {
				return err
			}
			out = append(out, a)
			return nil
		})
		if err != nil {
			return fmt.Errorf("threat address list: %w", err)
		}
		return nil
	})
	return out, err
}

// LastSeen returns the last request (unix ms) of every address of ips (full addresses) in f's raw rows; addresses
// without a request are missing. The lookup runs in chunks of 500 addresses.
func (q *Query) LastSeen(ctx context.Context, f Filter, ips []string) (map[string]int64, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	out := map[string]int64{}
	err := q.run(ctx, func(ctx context.Context) error {
		for chunk := range slices.Chunk(ips, 500) {
			w := q.newWhere()
			rawScope(&w, f, "r.", f.From.UnixMilli(), f.To.UnixMilli())
			args := make([]any, len(chunk))
			for i, ip := range chunk {
				args[i] = ip
			}
			w.add("r.ip_state = 0 AND r.ip IN ("+placeholders(len(args))+")", args...)
			err := q.each(ctx, `SELECT r.ip, MAX(r.ts) FROM an_requests r WHERE `+w.String()+` GROUP BY r.ip`, w.args, func(rs *sql.Rows) error {
				var ip string
				var last int64
				if err := rs.Scan(&ip, &last); err != nil {
					return err
				}
				out[ip] = last
				return nil
			})
			if err != nil {
				return fmt.Errorf("last seen: %w", err)
			}
		}
		return nil
	})
	return out, err
}

// AddrPoint is one bucket of an address profile: its requests, refused requests by block class and rule hits by
// rule (only those with requests).
type AddrPoint struct {
	T, Requests int64
	Blocked     map[string]int64
	Rules       map[string]int64
}

// AddrProfile are the raw rows of one full address in [From, To): every bucket of the step, first and last request
// (0 = none), country and autonomous system of its latest request.
type AddrProfile struct {
	From, To            int64
	Step                string
	Requests            int64
	FirstSeen, LastSeen int64
	Country             string
	ASN                 int64
	ASNOrg              string
	Points              []AddrPoint
	// Truncated reports that the range has no full row of the address but rows with its /24 or /48 (the privacy
	// level truncates it).
	Truncated bool
}

// AddrProfile returns the profile of a in [from, to) with buckets of step (hour or day). from is moved to the start of
// the raw retention when it is earlier (raw rows only).
func (q *Query) AddrProfile(ctx context.Context, a netip.Addr, from, to time.Time, step string) (AddrProfile, error) {
	st, ok := steps[step]
	if !ok || step == "minute" {
		return AddrProfile{}, fmt.Errorf("address profile: step %q", step)
	}
	a = a.WithZone("").Unmap()
	f, t := max(from.UnixMilli(), q.rawStart()), to.UnixMilli()
	f = alignDown(f, st.size)
	out := AddrProfile{From: f, To: t, Step: step, Points: []AddrPoint{}}
	if f >= t {
		return out, nil
	}
	ip := a.String()
	byBucket := map[int64]*AddrPoint{}
	err := q.run(ctx, func(ctx context.Context) error {
		err := q.each(ctx, `SELECT r.ts - r.ts % `+strconv.FormatInt(st.size, 10)+`, r.blocked, r.rule, COUNT(*), MIN(r.ts), MAX(r.ts)
FROM an_requests r WHERE r.ts >= ? AND r.ts < ? AND r.ip = ? AND r.ip_state = 0 GROUP BY 1, 2, 3`, []any{f, t, ip}, func(rs *sql.Rows) error {
			var b, n, first, last int64
			var blocked, rule int
			if err := rs.Scan(&b, &blocked, &rule, &n, &first, &last); err != nil {
				return err
			}
			p := byBucket[b]
			if p == nil {
				p = &AddrPoint{T: b, Blocked: map[string]int64{}, Rules: map[string]int64{}}
				byBucket[b] = p
			}
			p.Requests += n
			out.Requests += n
			if name := BlockName(blocked); name != "" {
				p.Blocked[name] += n
			}
			if name := RuleName(rule); name != "" {
				p.Rules[name] += n
			}
			if out.FirstSeen == 0 || first < out.FirstSeen {
				out.FirstSeen = first
			}
			out.LastSeen = max(out.LastSeen, last)
			return nil
		})
		if err != nil {
			return fmt.Errorf("address profile: %w", err)
		}
		if out.Requests == 0 {
			var n int64
			if err := q.db.R.QueryRowContext(ctx, q.db.Rebind(`SELECT COUNT(*) FROM an_requests WHERE ts >= ? AND ts < ? AND ip = ? AND ip_state = 1`),
				f, t, TruncateIP(a)).Scan(&n); err != nil {
				return fmt.Errorf("address profile: %w", err)
			}
			out.Truncated = n > 0
			return nil
		}
		err = q.db.R.QueryRowContext(ctx, q.db.Rebind(`SELECT r.country, r.asn, COALESCE(s.org, '') FROM an_requests r
LEFT JOIN an_asns s ON s.asn = r.asn WHERE r.ts = ? AND r.ip = ? AND r.ip_state = 0 ORDER BY r.id DESC LIMIT 1`), out.LastSeen, ip).Scan(
			&out.Country, &out.ASN, &out.ASNOrg)
		if err != nil {
			return fmt.Errorf("address profile: %w", err)
		}
		return nil
	})
	if err != nil {
		return AddrProfile{}, err
	}
	for b := f; b < t; b += st.size {
		p := AddrPoint{T: b, Blocked: map[string]int64{}, Rules: map[string]int64{}}
		if x := byBucket[b]; x != nil {
			p = *x
		}
		out.Points = append(out.Points, p)
	}
	return out, nil
}

// CountAfter counts the requests of the full address ip in (after, to): the returns after a block ended.
func (q *Query) CountAfter(ctx context.Context, ip string, after, to int64) (int64, error) {
	var n int64
	err := q.run(ctx, func(ctx context.Context) error {
		return q.db.R.QueryRowContext(ctx, q.db.Rebind(`SELECT COUNT(*) FROM an_requests WHERE ts > ? AND ts < ? AND ip = ? AND ip_state = 0`),
			after, to, ip).Scan(&n)
	})
	return n, err
}
