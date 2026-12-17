package builds

import (
	"fmt"
	"strconv"
	"strings"
)

// NodeRelease is one entry of the Node release index.
type NodeRelease struct {
	Version string // "22.21.0" (a leading "v" is accepted)
	LTS     string // LTS codename or ""
}

type semver [3]int

func (a semver) cmp(b semver) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// partial is a version with 0–3 numeric parts ("22", "22.11", "22.x", "22.11.1").
type partial struct {
	n    int
	vals semver
}

func (p partial) lo() semver { return p.vals }

// bump is the smallest version above everything the partial covers (n == 0: none).
func (p partial) bump() semver {
	b := p.vals
	switch p.n {
	case 1:
		b = semver{b[0] + 1, 0, 0}
	case 2:
		b = semver{b[0], b[1] + 1, 0}
	case 3:
		b = semver{b[0], b[1], b[2] + 1}
	}
	return b
}

func parsePartial(s string) (partial, error) {
	bad := fmt.Errorf("invalid Node version %q", s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "=")
	if s == "" {
		return partial{}, bad
	}
	parts := strings.Split(s, ".")
	if len(parts) > 3 {
		return partial{}, bad
	}
	var p partial
	wild := false
	for i, part := range parts {
		if part == "x" || part == "X" || part == "*" {
			wild = true
			continue
		}
		if wild {
			return partial{}, bad
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || part[0] == '+' || part[0] == '-' {
			return partial{}, bad
		}
		p.vals[i] = n
		p.n = i + 1
	}
	return p, nil
}

func parseVersion(s string) (semver, bool) {
	p, err := parsePartial(s)
	if err != nil || p.n != 3 {
		return semver{}, false
	}
	return p.vals, true
}

func isOp(s string) bool {
	switch s {
	case "^", "~", ">=", ">", "<=", "<", "=":
		return true
	}
	return false
}

// comparator turns "^24", ">=20", "22.x" ... into a predicate.
func comparator(tok string) (func(semver) bool, error) {
	i := 0
	for i < len(tok) && strings.IndexByte("^~<>=", tok[i]) >= 0 {
		i++
	}
	op, rest := tok[:i], tok[i:]
	if op != "" && !isOp(op) {
		return nil, fmt.Errorf("invalid Node version %q", tok)
	}
	p, err := parsePartial(rest)
	if err != nil {
		return nil, fmt.Errorf("invalid Node version %q", tok)
	}
	if p.n == 0 {
		if op != "" {
			return nil, fmt.Errorf("invalid Node version %q", tok)
		}
		return func(semver) bool { return true }, nil
	}
	lo, hi := p.lo(), p.bump()
	switch op {
	case "", "=":
		return func(v semver) bool { return v.cmp(lo) >= 0 && v.cmp(hi) < 0 }, nil
	case ">=":
		return func(v semver) bool { return v.cmp(lo) >= 0 }, nil
	case ">":
		return func(v semver) bool { return v.cmp(hi) >= 0 }, nil
	case "<":
		return func(v semver) bool { return v.cmp(lo) < 0 }, nil
	case "<=":
		return func(v semver) bool { return v.cmp(hi) < 0 }, nil
	case "~":
		up := semver{lo[0], lo[1] + 1, 0}
		if p.n == 1 {
			up = semver{lo[0] + 1, 0, 0}
		}
		return func(v semver) bool { return v.cmp(lo) >= 0 && v.cmp(up) < 0 }, nil
	default: // ^
		var up semver
		switch {
		case lo[0] > 0 || p.n < 2:
			up = semver{lo[0] + 1, 0, 0}
		case lo[1] > 0 || p.n < 3:
			up = semver{0, lo[1] + 1, 0}
		default:
			up = semver{0, 0, lo[2] + 1}
		}
		return func(v semver) bool { return v.cmp(lo) >= 0 && v.cmp(up) < 0 }, nil
	}
}

// alternative parses one `||` branch: comparators joined by spaces, or a hyphen range "a - b".
func alternative(s string) (func(semver) bool, error) {
	toks := strings.Fields(s)
	if len(toks) == 0 {
		return nil, fmt.Errorf("empty Node version range")
	}
	var preds []func(semver) bool
	for i := 0; i < len(toks); i++ {
		if i+2 < len(toks) && toks[i+1] == "-" {
			a, err := parsePartial(toks[i])
			if err != nil {
				return nil, err
			}
			b, err := parsePartial(toks[i+2])
			if err != nil {
				return nil, err
			}
			lo, hi, bounded := a.lo(), b.bump(), b.n > 0
			preds = append(preds, func(v semver) bool { return v.cmp(lo) >= 0 && (!bounded || v.cmp(hi) < 0) })
			i += 2
			continue
		}
		t := toks[i]
		if isOp(t) && i+1 < len(toks) {
			i++
			t += toks[i]
		}
		pred, err := comparator(t)
		if err != nil {
			return nil, err
		}
		preds = append(preds, pred)
	}
	return func(v semver) bool {
		for _, p := range preds {
			if !p(v) {
				return false
			}
		}
		return true
	}, nil
}

// MatchNode returns the newest release in list that satisfies spec (exact, partial, ^ ~ >= > < <=, space = AND,
// ||, "a - b", lts/*, lts/<codename>, node/latest/current). ok is false when none matches; err for a spec
// that cannot be parsed.
func MatchNode(spec string, list []NodeRelease) (NodeRelease, bool, error) {
	s := strings.ToLower(strings.TrimSpace(spec))
	if s == "" {
		return NodeRelease{}, false, fmt.Errorf("empty Node version")
	}
	var match func(NodeRelease, semver) bool
	switch {
	case s == "node" || s == "latest" || s == "current":
		match = func(NodeRelease, semver) bool { return true }
	case s == "lts/*":
		match = func(r NodeRelease, _ semver) bool { return r.LTS != "" }
	case strings.HasPrefix(s, "lts/"):
		name := strings.TrimPrefix(s, "lts/")
		if name == "" {
			return NodeRelease{}, false, fmt.Errorf("invalid Node version %q", spec)
		}
		match = func(r NodeRelease, _ semver) bool { return strings.EqualFold(r.LTS, name) }
	default:
		var alts []func(semver) bool
		for _, part := range strings.Split(s, "||") {
			a, err := alternative(part)
			if err != nil {
				return NodeRelease{}, false, err
			}
			alts = append(alts, a)
		}
		match = func(_ NodeRelease, v semver) bool {
			for _, a := range alts {
				if a(v) {
					return true
				}
			}
			return false
		}
	}
	var best NodeRelease
	var bestV semver
	found := false
	for _, r := range list {
		v, ok := parseVersion(r.Version)
		if !ok || !match(r, v) {
			continue
		}
		if !found || v.cmp(bestV) > 0 {
			best, bestV, found = r, v, true
		}
	}
	return best, found, nil
}
