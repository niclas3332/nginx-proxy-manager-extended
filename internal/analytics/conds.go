package analytics

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	// MaxConds is the number of conditions a filter can hold.
	MaxConds = 20
	// MaxCondValues is the number of values one condition can hold.
	MaxCondValues = 20
)

// Cond is one filter condition: Field Op Values. Several values of one condition are ORed (between takes exactly two:
// low and high); several conditions are ANDed, also with the single-value filters of Filter.
type Cond struct {
	Field, Op string
	Values    []string
}

// Condition operators.
const (
	OpIs       = "is"
	OpNot      = "not" // is not: NOT (is)
	OpContains = "contains"
	OpPrefix   = "prefix"
	OpBetween  = "between"
)

// CondFields are the fields of a condition.
var CondFields = []string{"domain", "path", "ip", "country", "status", "status_class", "method", "browser", "os", "device",
	"referrer_domain", "asn", "user_agent", "bot", "blocked", "rule"}

// BlockedValues are the values of a blocked condition (the block class names; none = not refused) and RuleValues
// those of a rule condition (the per-request scanner rules; none = no rule hit).
var (
	BlockedValues = []string{"none", BlockedScanner, BlockedCrowdSec, BlockedUA, BlockedRate, BlockedConn, BlockedAppSec, BlockedCaptcha,
		"deny", "misdirected", "honeypot"}
	RuleValues = []string{"none", "attack_paths", "default_server", "no_user_agent", "user_agents", "honeypot"}
)

var (
	textOps   = []string{OpIs, OpNot, OpContains, OpPrefix}
	numberOps = []string{OpIs, OpNot, OpBetween}
	exactOps  = []string{OpIs, OpNot}

	countryPattern = regexp.MustCompile(`^[A-Z]{2}$`)
	deviceNames    = []string{"desktop", "mobile", "tablet", "bot", "other"}
)

// condOps returns the operators of field; nil for an unknown field.
func condOps(field string) []string {
	switch field {
	case "domain", "path", "referrer_domain", "browser", "os", "method", "user_agent":
		return textOps
	case "status", "asn":
		return numberOps
	case "country", "device", "bot", "status_class", "ip", "blocked", "rule":
		return exactOps
	}
	return nil
}

// condMaxLen is the length limit (characters) of one value of field.
func condMaxLen(field string) int {
	switch field {
	case "path", "referrer_domain", "user_agent":
		return 2048
	}
	return 512
}

// rawOnly reports whether only raw rows can apply c: everything except domain (an_domains, every table has
// domain_id) and country, status_class, bot, blocked and rule (rollup columns).
func (c Cond) rawOnly() bool {
	switch c.Field {
	case "domain", "country", "status_class", "bot", "blocked", "rule":
		return false
	}
	return true
}

// ParseCond parses the wire form field:op:v1,v2 (split at the first two ":"; values split at "," not escaped with
// "\"; "\," is a comma and "\\" a backslash inside a value). It normalizes the values (country, method upper case;
// domain, referrer_domain, device, bot lower case; numbers and IPs in their canonical form) and validates the result.
// Errors are *hosts.ValidationError with field "filter".
func ParseCond(s string) (Cond, error) {
	field, rest, ok1 := strings.Cut(s, ":")
	op, vals, ok2 := strings.Cut(rest, ":")
	if !ok1 || !ok2 {
		return Cond{}, condErr("must be field:op:values, e.g. path:prefix:/api")
	}
	c := Cond{Field: field, Op: op, Values: splitCondValues(vals)}
	c.normalize()
	if err := c.Validate(); err != nil {
		return Cond{}, err
	}
	return c, nil
}

// ParseConds parses every wire form of ss (at most MaxConds). Errors are *hosts.ValidationError with field
// filter[i] (i = index in ss) or filter.
func ParseConds(ss []string) ([]Cond, error) {
	if len(ss) > MaxConds {
		return nil, &hosts.ValidationError{Field: "filter", Reason: fmt.Sprintf("at most %d conditions", MaxConds)}
	}
	var out []Cond
	for i, s := range ss {
		c, err := ParseCond(s)
		if err != nil {
			return nil, indexCondErr(i, err)
		}
		out = append(out, c)
	}
	return out, nil
}

// String returns the wire form of c (the input of ParseCond).
func (c Cond) String() string {
	vals := make([]string, len(c.Values))
	for i, v := range c.Values {
		vals[i] = strings.NewReplacer(`\`, `\\`, `,`, `\,`).Replace(v)
	}
	return c.Field + ":" + c.Op + ":" + strings.Join(vals, ",")
}

// splitCondValues splits at "," that is not escaped; "\," and "\\" are unescaped, any other "\" stays.
func splitCondValues(s string) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case ch == '\\' && i+1 < len(s) && (s[i+1] == ',' || s[i+1] == '\\'):
			cur.WriteByte(s[i+1])
			i++
		case ch == ',':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(ch)
		}
	}
	return append(out, cur.String())
}

// normalize brings the values into the form they are stored in; a value that does not parse stays for Validate.
func (c *Cond) normalize() {
	for i, v := range c.Values {
		switch c.Field {
		case "country", "method":
			c.Values[i] = strings.ToUpper(v)
		case "domain", "referrer_domain", "device", "bot", "blocked", "rule":
			c.Values[i] = strings.ToLower(v)
		case "status", "status_class", "asn":
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				c.Values[i] = strconv.FormatInt(n, 10)
			}
		case "ip":
			if ip, ok := normalizeCondIP(strings.TrimSpace(v)); ok {
				c.Values[i] = ip
			}
		}
	}
}

// normalizeCondIP returns the stored text form of an address or a CIDR without host bits (IPv4-mapped unmapped).
func normalizeCondIP(v string) (string, bool) {
	if a, err := netip.ParseAddr(v); err == nil {
		if a.Zone() != "" {
			return "", false
		}
		return a.Unmap().String(), true
	}
	pfx, err := netip.ParsePrefix(v)
	if err != nil || pfx != pfx.Masked() {
		return "", false
	}
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
	}
	return pfx.String(), true
}

func condErr(reason string) error { return &hosts.ValidationError{Field: "filter", Reason: reason} }

// indexCondErr names the condition i in a validation error of a condition.
func indexCondErr(i int, err error) error {
	reason := err.Error()
	if verr, ok := err.(*hosts.ValidationError); ok {
		reason = verr.Reason
	}
	return &hosts.ValidationError{Field: fmt.Sprintf("filter[%d]", i), Reason: reason}
}

// Validate checks the field, operator and values of c. Errors are *hosts.ValidationError with field "filter".
func (c Cond) Validate() error {
	ops := condOps(c.Field)
	if ops == nil {
		return condErr(fmt.Sprintf("unknown field %q; use one of %s", c.Field, strings.Join(CondFields, ", ")))
	}
	if !slices.Contains(ops, c.Op) {
		return condErr(fmt.Sprintf("%s does not support %q; use %s", c.Field, c.Op, strings.Join(ops, ", ")))
	}
	if len(c.Values) == 0 || len(c.Values) > MaxCondValues {
		return condErr(fmt.Sprintf("%s needs 1 to %d values", c.Field, MaxCondValues))
	}
	if c.Op == OpBetween && len(c.Values) != 2 {
		return condErr("between needs exactly two values: low,high")
	}
	nums := make([]int64, len(c.Values))
	for i, v := range c.Values {
		if v == "" {
			return condErr("values must not be empty")
		}
		if !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
			return condErr("values must be valid UTF-8 without NUL characters")
		}
		if max := condMaxLen(c.Field); utf8.RuneCountInString(v) > max {
			return condErr(fmt.Sprintf("a %s value has at most %d characters", c.Field, max))
		}
		var bad string
		switch c.Field {
		case "country":
			if !countryPattern.MatchString(v) {
				bad = "must be an ISO 3166-1 alpha-2 country code such as DE"
			}
		case "device":
			if !slices.Contains(deviceNames, v) {
				bad = "must be one of " + strings.Join(deviceNames, ", ")
			}
		case "bot":
			if v != "true" && v != "false" {
				bad = "must be true or false"
			}
		case "blocked":
			if !slices.Contains(BlockedValues, v) {
				bad = "must be one of " + strings.Join(BlockedValues, ", ")
			}
		case "rule":
			if !slices.Contains(RuleValues, v) {
				bad = "must be one of " + strings.Join(RuleValues, ", ")
			}
		case "ip":
			if n, ok := normalizeCondIP(v); !ok || n != v {
				bad = "must be an IP address or a CIDR without host bits"
			}
		case "status", "status_class", "asn":
			n, err := strconv.ParseInt(v, 10, 64)
			lo, hi := int64(100), int64(599)
			switch c.Field {
			case "status_class":
				lo, hi = 1, 5
			case "asn":
				lo, hi = 1, 1<<32-1
			}
			if err != nil || n < lo || n > hi || strconv.FormatInt(n, 10) != v {
				bad = fmt.Sprintf("must be a number from %d to %d", lo, hi)
			}
			nums[i] = n
		}
		if bad != "" {
			return condErr(fmt.Sprintf("%s value %q %s", c.Field, v, bad))
		}
	}
	if c.Op == OpBetween && nums[0] > nums[1] {
		return condErr("between needs low,high with low not above high")
	}
	return nil
}

// ipInside reports whether the stored IP text (an address or a CIDR) lies inside prefix: an address in the
// prefix, or a stored prefix inside the filter prefix. Invalid text is never inside.
func ipInside(stored, prefix string) bool {
	pfx, err := netip.ParsePrefix(prefix)
	if err != nil {
		return false
	}
	if a, err := netip.ParseAddr(stored); err == nil {
		return pfx.Contains(a.Unmap())
	}
	sp, err := netip.ParsePrefix(stored)
	if err != nil {
		return false
	}
	return sp.Bits() >= pfx.Bits() && pfx.Contains(sp.Addr())
}

// escapeLike escapes the LIKE wildcards % and _ and the escape character \.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// likePattern returns the LIKE pattern of v for contains or prefix.
func likePattern(op, v string) string {
	if op == OpPrefix {
		return escapeLike(v) + "%"
	}
	return "%" + escapeLike(v) + "%"
}

// textExpr is the condition on the text column col for is (and not, which the caller wraps), contains and prefix.
func textExpr(col, op string, values []string) (string, []any) {
	args := make([]any, len(values))
	switch op {
	case OpContains, OpPrefix:
		parts := make([]string, len(values))
		for i, v := range values {
			parts[i] = "LOWER(" + col + ") LIKE LOWER(?) ESCAPE '\\'"
			args[i] = likePattern(op, v)
		}
		return "(" + strings.Join(parts, " OR ") + ")", args
	}
	for i, v := range values {
		args[i] = v
	}
	return col + " IN (" + placeholders(len(values)) + ")", args
}

// numberExpr is the condition on the number column (or expression) col for is and between.
func numberExpr(col, op string, values []string) (string, []any) {
	args := make([]any, len(values))
	for i, v := range values {
		args[i], _ = strconv.ParseInt(v, 10, 64)
	}
	if op == OpBetween {
		return col + " BETWEEN ? AND ?", args
	}
	return col + " IN (" + placeholders(len(values)) + ")", args
}

// sqlExpr is the SQL of c on a table with alias p (with its dot, or ""): an_requests for every field, a rollup or
// daily table for domain, country, status_class, bot, blocked and rule. statusClass is the status class expression of the table;
// pg selects the Postgres form of the ip condition.
func (c Cond) sqlExpr(p, statusClass string, pg bool) (string, []any) {
	var expr string
	var args []any
	op := c.Op
	if op == OpNot {
		op = OpIs
	}
	sub := func(col, table, match string) {
		e, a := textExpr(match, op, c.Values)
		expr, args = p+col+" IN (SELECT id FROM "+table+" WHERE "+e+")", a
	}
	switch c.Field {
	case "domain":
		sub("domain_id", "an_domains", "name")
	case "path":
		if op == OpIs {
			parts := make([]string, len(c.Values))
			for i, v := range c.Values {
				parts[i] = "(hash = ? AND path = ?)"
				args = append(args, textHash(v), v)
			}
			expr = p + "path_id IN (SELECT id FROM an_paths WHERE " + strings.Join(parts, " OR ") + ")"
		} else {
			sub("path_id", "an_paths", "path")
		}
	case "referrer_domain":
		sub("referrer_id", "an_referrers", "domain")
	case "browser":
		sub("agent_id", "an_agents", "browser")
	case "os":
		sub("agent_id", "an_agents", "os")
	case "device":
		sub("agent_id", "an_agents", "device")
	case "user_agent":
		sub("agent_id", "an_agents", "ua")
	case "method":
		expr, args = textExpr(p+"method", op, c.Values)
	case "country":
		expr, args = textExpr(p+"country", op, c.Values)
	case "status":
		expr, args = numberExpr(p+"status", op, c.Values)
	case "asn":
		expr, args = numberExpr(p+"asn", op, c.Values)
	case "status_class":
		expr, args = numberExpr(statusClass, op, c.Values)
	case "bot":
		parts := make([]string, len(c.Values))
		for i, v := range c.Values {
			parts[i] = "?"
			if v == "true" {
				args = append(args, 1)
			} else {
				args = append(args, 0)
			}
		}
		expr = p + "bot IN (" + strings.Join(parts, ", ") + ")"
	case "blocked", "rule":
		names := BlockedValues
		if c.Field == "rule" {
			names = RuleValues
		}
		for _, v := range c.Values {
			args = append(args, classCode(c.Field, slices.Index(names, v)))
		}
		expr = p + c.Field + " IN (" + placeholders(len(c.Values)) + ")"
	case "ip":
		parts := make([]string, len(c.Values))
		for i, v := range c.Values {
			switch {
			case !strings.Contains(v, "/"):
				parts[i] = p + "ip = ?"
			case pg:
				parts[i] = "CASE WHEN " + p + "ip_state < 2 THEN CAST(" + p + "ip AS inet) END <<= CAST(? AS inet)"
			default:
				parts[i] = "npme_ip_in(" + p + "ip, ?) = 1"
			}
			args = append(args, v)
		}
		expr = "(" + p + "ip_state < 2 AND (" + strings.Join(parts, " OR ") + "))"
	}
	if c.Op == OpNot {
		expr = "NOT (" + expr + ")"
	}
	return expr, args
}

// field returns the value of the condition's field in r as text ("" for an unknown field).
func (c Cond) field(r RequestRow) string {
	switch c.Field {
	case "domain":
		return r.Domain
	case "path":
		return r.Path
	case "referrer_domain":
		return r.ReferrerDomain
	case "browser":
		return r.Browser
	case "os":
		return r.OS
	case "device":
		return r.Device
	case "user_agent":
		return r.UserAgent
	case "method":
		return r.Method
	case "country":
		return r.Country
	case "status":
		return strconv.Itoa(r.Status)
	case "status_class":
		return strconv.Itoa(StatusClass(r.Status))
	case "asn":
		return strconv.FormatInt(r.ASN, 10)
	case "bot":
		return strconv.FormatBool(r.Bot)
	case "ip":
		return r.IP
	case "blocked":
		return cmp.Or(r.Blocked, "none")
	case "rule":
		return cmp.Or(r.Rule, "none")
	}
	return ""
}

// classCode is the stored code of the value at index i of BlockedValues (field blocked) or RuleValues (field rule):
// none is 0, the others follow the order of the block classes and rule codes.
func classCode(field string, i int) int {
	if field == "blocked" {
		if i <= 0 {
			return BlockNone
		}
		return slices.Index(blockNames[:], BlockedValues[i])
	}
	if i <= 0 {
		return RuleNone
	}
	return slices.Index(ruleNames[:], RuleValues[i])
}

// match reports whether r passes c, with the same rules as sqlExpr.
func (c Cond) match(r RequestRow) bool {
	v := c.field(r)
	var hit bool
	switch c.Op {
	case OpContains, OpPrefix:
		lv := strings.ToLower(v)
		for _, want := range c.Values {
			lw := strings.ToLower(want)
			if c.Op == OpPrefix && strings.HasPrefix(lv, lw) || c.Op == OpContains && strings.Contains(lv, lw) {
				return true
			}
		}
		return false
	case OpBetween:
		n, _ := strconv.ParseInt(v, 10, 64)
		lo, _ := strconv.ParseInt(c.Values[0], 10, 64)
		hi, _ := strconv.ParseInt(c.Values[1], 10, 64)
		return n >= lo && n <= hi
	}
	if c.Field == "ip" {
		if r.IPState != "none" && r.IP != "" {
			for _, want := range c.Values {
				if want == v || strings.Contains(want, "/") && ipInside(v, want) {
					hit = true
					break
				}
			}
		}
	} else {
		hit = slices.Contains(c.Values, v)
	}
	return hit != (c.Op == OpNot)
}
