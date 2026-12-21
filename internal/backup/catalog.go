package backup

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Set selects one of the two schemas of npme.
type Set int

const (
	// ConfigSet = every table that is not an analytics table and not the goose table.
	ConfigSet Set = iota
	// AnalyticsSet = every an_ table except the analytics goose table.
	AnalyticsSet
)

// SkipTables are config tables that are not part of a backup (table -> reason). A restore still empties them.
var SkipTables = map[string]string{
	"sessions":          "sessions end with a restore",
	"uptime_results":    "raw uptime checks",
	"notify_events":     "notification history",
	"notify_deliveries": "notification send queue",
	"notify_dedup":      "notification repeat state",
	"app_metrics":       "app memory samples",
	"oauth_tokens":      "OAuth access and refresh tokens end with a restore",
}

// MergeTables are replaced by a merge on restore: nothing is deleted and backup rows are added when their key is new.
var MergeTables = map[string]bool{"audit_log": true}

// Table describes one table in the order and shape the dump uses.
type Table struct {
	Name    string
	Columns []string
	PK      []string
	Parents []string // tables this table references through a foreign key (without itself)
}

// Querier is the read side of *sql.DB, *sql.Tx and *sql.Conn.
type Querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

var identRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

func quote(name string) string { return `"` + name + `"` }

func (t Table) validate() error {
	if !identRE.MatchString(t.Name) {
		return fmt.Errorf("invalid table name %q", t.Name)
	}
	if len(t.Columns) == 0 {
		return fmt.Errorf("table %s has no columns", t.Name)
	}
	for _, c := range t.Columns {
		if !identRE.MatchString(c) {
			return fmt.Errorf("table %s: invalid column name %q", t.Name, c)
		}
	}
	return nil
}

func (t Table) columnList() string {
	q := make([]string, len(t.Columns))
	for i, c := range t.Columns {
		q[i] = quote(c)
	}
	return strings.Join(q, ", ")
}

func (t Table) orderBy() string {
	cols := t.PK
	if len(cols) == 0 {
		cols = t.Columns
	}
	q := make([]string, len(cols))
	for i, c := range cols {
		q[i] = quote(c)
	}
	return strings.Join(q, ", ")
}

func inSet(name string, set Set) bool {
	if set == AnalyticsSet {
		return strings.HasPrefix(name, "an_") && name != "an_goose_db_version"
	}
	return !strings.HasPrefix(name, "an_") && !strings.HasPrefix(name, "fleet_") && name != "goose_db_version" && !strings.HasPrefix(name, "sqlite_")
}

// Tables returns the tables of set that a backup dumps (SkipTables removed), parents first.
func Tables(ctx context.Context, q Querier, d config.DBDriver, set Set) ([]Table, error) {
	all, err := AllTables(ctx, q, d, set)
	if err != nil {
		return nil, err
	}
	out := all[:0:0]
	for _, t := range all {
		if _, skip := SkipTables[t.Name]; !skip {
			out = append(out, t)
		}
	}
	return out, nil
}

// AllTables is [Tables] including SkipTables. A restore deletes in reverse order over this list.
func AllTables(ctx context.Context, q Querier, d config.DBDriver, set Set) ([]Table, error) {
	var (
		cols    map[string][]string
		pks     map[string][]string
		parents map[string][]string
		err     error
	)
	switch d {
	case config.DriverSQLite:
		cols, pks, parents, err = sqliteCatalog(ctx, q)
	case config.DriverPostgres:
		cols, pks, parents, err = postgresCatalog(ctx, q)
	default:
		return nil, fmt.Errorf("unsupported database driver %q", d)
	}
	if err != nil {
		return nil, err
	}
	var own map[string]bool // Postgres: only npme's config tables (the schema may be shared)
	if d == config.DriverPostgres && set == ConfigSet {
		if own, err = store.MigrationTables(); err != nil {
			return nil, err
		}
	}
	byName := map[string]Table{}
	for name, c := range cols {
		if !inSet(name, set) || (own != nil && !own[name]) {
			continue
		}
		t := Table{Name: name, Columns: c, PK: pks[name]}
		for _, p := range parents[name] {
			if p == name {
				return nil, fmt.Errorf("table %s references itself: not supported", name)
			}
			if inSet(p, set) {
				t.Parents = append(t.Parents, p)
			}
		}
		sort.Strings(t.Parents)
		t.Parents = dedupe(t.Parents)
		if err := t.validate(); err != nil {
			return nil, err
		}
		byName[name] = t
	}
	return sortTables(byName)
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// sortTables orders tables parents first (Kahn, ties by name). A cycle is an error.
func sortTables(byName map[string]Table) ([]Table, error) {
	pending := map[string]int{}
	children := map[string][]string{}
	var ready []string
	for name, t := range byName {
		n := 0
		for _, p := range t.Parents {
			if _, ok := byName[p]; ok {
				n++
				children[p] = append(children[p], name)
			}
		}
		pending[name] = n
		if n == 0 {
			ready = append(ready, name)
		}
	}
	var out []Table
	for len(ready) > 0 {
		sort.Strings(ready)
		name := ready[0]
		ready = ready[1:]
		out = append(out, byName[name])
		for _, c := range children[name] {
			pending[c]--
			if pending[c] == 0 {
				ready = append(ready, c)
			}
		}
	}
	if len(out) != len(byName) {
		var stuck []string
		for name, n := range pending {
			if n > 0 {
				stuck = append(stuck, name)
			}
		}
		sort.Strings(stuck)
		return nil, fmt.Errorf("foreign keys form a cycle between tables: %s", strings.Join(stuck, ", "))
	}
	return out, nil
}

func sqliteCatalog(ctx context.Context, q Querier) (cols, pks, parents map[string][]string, err error) {
	cols, pks, parents = map[string][]string{}, map[string][]string{}, map[string][]string{}
	rows, err := q.QueryContext(ctx, `SELECT m.name, p.name, p.pk FROM sqlite_master m, pragma_table_info(m.name) p
WHERE m.type = 'table' ORDER BY m.name, p.cid`)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read table columns: %w", err)
	}
	type pkCol struct {
		name string
		pos  int
	}
	pkPos := map[string][]pkCol{}
	for rows.Next() {
		var t, c string
		var pk int
		if err := rows.Scan(&t, &c, &pk); err != nil {
			_ = rows.Close()
			return nil, nil, nil, err
		}
		cols[t] = append(cols[t], c)
		if pk > 0 {
			pkPos[t] = append(pkPos[t], pkCol{c, pk})
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, nil, err
	}
	_ = rows.Close()
	for t, l := range pkPos {
		sort.Slice(l, func(i, j int) bool { return l[i].pos < l[j].pos })
		for _, c := range l {
			pks[t] = append(pks[t], c.name)
		}
	}
	rows, err = q.QueryContext(ctx, `SELECT m.name, f."table" FROM sqlite_master m, pragma_foreign_key_list(m.name) f
WHERE m.type = 'table'`)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read foreign keys: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var t, p string
		if err := rows.Scan(&t, &p); err != nil {
			return nil, nil, nil, err
		}
		parents[t] = append(parents[t], p)
	}
	return cols, pks, parents, rows.Err()
}

func postgresCatalog(ctx context.Context, q Querier) (cols, pks, parents map[string][]string, err error) {
	cols, pks, parents = map[string][]string{}, map[string][]string{}, map[string][]string{}
	read := func(query string, fn func(a, b string)) error {
		rows, err := q.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var a, b string
			if err := rows.Scan(&a, &b); err != nil {
				return err
			}
			fn(a, b)
		}
		return rows.Err()
	}
	if err := read(`SELECT c.table_name, c.column_name FROM information_schema.columns c
JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
WHERE c.table_schema = current_schema() AND t.table_type = 'BASE TABLE' ORDER BY c.table_name, c.ordinal_position`,
		func(t, c string) { cols[t] = append(cols[t], c) }); err != nil {
		return nil, nil, nil, fmt.Errorf("read table columns: %w", err)
	}
	if err := read(`SELECT c.relname, a.attname FROM pg_constraint k
JOIN pg_class c ON c.oid = k.conrelid
JOIN LATERAL unnest(k.conkey) WITH ORDINALITY AS u(attnum, ord) ON true
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = u.attnum
WHERE k.contype = 'p' AND c.relnamespace = current_schema()::regnamespace ORDER BY c.relname, u.ord`,
		func(t, c string) { pks[t] = append(pks[t], c) }); err != nil {
		return nil, nil, nil, fmt.Errorf("read primary keys: %w", err)
	}
	if err := read(`SELECT c.relname, p.relname FROM pg_constraint k
JOIN pg_class c ON c.oid = k.conrelid JOIN pg_class p ON p.oid = k.confrelid
WHERE k.contype = 'f' AND c.relnamespace = current_schema()::regnamespace`,
		func(t, p string) { parents[t] = append(parents[t], p) }); err != nil {
		return nil, nil, nil, fmt.Errorf("read foreign keys: %w", err)
	}
	return cols, pks, parents, nil
}

// DumpFilter returns the row filter a dump of t needs (nil = all rows): an_kv drops the daily salts, kv drops the
// fleet.* keys (fleet state belongs to the instance, never to a backup), the installation IDs (one per installation;
// the manifest names them) and the LAN addresses (they belong to the machine).
func DumpFilter(t Table) func(row []any) bool {
	if t.Name != "an_kv" && t.Name != "kv" {
		return nil
	}
	prefix, skip := "salt:", []string{}
	if t.Name == "kv" {
		prefix, skip = "fleet.", []string{store.InstallationIDKey, store.PreviousInstallationIDsKey, store.LANAddressesKey}
	}
	idx := -1
	for i, c := range t.Columns {
		if c == "key" {
			idx = i
		}
	}
	if idx < 0 {
		return nil
	}
	return func(row []any) bool {
		k, _ := row[idx].(string)
		return !strings.HasPrefix(k, prefix) && !slices.Contains(skip, k)
	}
}
