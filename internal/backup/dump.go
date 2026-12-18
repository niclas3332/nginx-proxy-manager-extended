package backup

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	insertBatchRows = 100
	chunkRows       = 5000
	maxDumpLine     = 256 << 20
)

// Snapshot is one consistent read-only view of a database (Ruling 4). The own connection never blocks writers.
type Snapshot struct {
	Tx      *sql.Tx
	Dialect config.DBDriver

	close func() error
}

// OpenSnapshot opens a read-only transaction on its own single connection: SQLite WAL snapshot or Postgres
// REPEATABLE READ.
func OpenSnapshot(ctx context.Context, d config.DBDriver, dsn string) (*Snapshot, error) {
	var (
		db  *sql.DB
		err error
	)
	switch d {
	case config.DriverSQLite:
		db, err = sql.Open("sqlite", "file:"+store.SQLitePath(dsn)+"?mode=ro&_pragma=busy_timeout(5000)")
	case config.DriverPostgres:
		db, err = sql.Open("pgx", dsn)
	default:
		return nil, fmt.Errorf("unsupported database driver %q", d)
	}
	if err != nil {
		return nil, fmt.Errorf("open database for backup: %w", err)
	}
	db.SetMaxOpenConns(1)
	opts := &sql.TxOptions{}
	if d == config.DriverPostgres {
		opts = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	}
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("start backup snapshot: %w", err)
	}
	// a deferred SQLite transaction takes its snapshot at the first read
	var one int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM "+map[bool]string{true: "sqlite_master", false: "pg_class"}[d == config.DriverSQLite]).Scan(&one); err != nil {
		_ = tx.Rollback()
		_ = db.Close()
		return nil, fmt.Errorf("start backup snapshot: %w", err)
	}
	return &Snapshot{Tx: tx, Dialect: d, close: func() error {
		_ = tx.Rollback()
		return db.Close()
	}}, nil
}

// Close ends the transaction and closes the connection.
func (s *Snapshot) Close() error {
	if s.close == nil {
		return nil
	}
	err := s.close()
	s.close = nil
	return err
}

func scanRow(rows *sql.Rows, n int) ([]any, error) {
	vals := make([]any, n)
	ptrs := make([]any, n)
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return nil, err
	}
	for i, v := range vals {
		if b, ok := v.([]byte); ok && utf8.Valid(b) {
			vals[i] = string(b)
		}
	}
	return vals, nil
}

func selectRows(ctx context.Context, q Querier, t Table) (*sql.Rows, error) {
	return q.QueryContext(ctx, "SELECT "+t.columnList()+" FROM "+quote(t.Name)+" ORDER BY "+t.orderBy())
}

// DumpTable writes the table as JSONL: a header line and one array per row in primary key order. Rows for which
// filter returns false are left out. It returns the number of rows written.
func DumpTable(ctx context.Context, q Querier, d config.DBDriver, t Table, w io.Writer, filter func(row []any) bool) (int64, error) {
	if err := t.validate(); err != nil {
		return 0, err
	}
	head, err := json.Marshal(struct {
		Table   string   `json:"table"`
		Columns []string `json:"columns"`
	}{t.Name, t.Columns})
	if err != nil {
		return 0, err
	}
	bw := bufio.NewWriterSize(w, 64<<10)
	bw.Write(head)
	bw.WriteByte('\n')
	rows, err := selectRows(ctx, q, t)
	if err != nil {
		return 0, fmt.Errorf("read table %s: %w", t.Name, err)
	}
	defer func() { _ = rows.Close() }()
	var n int64
	var line []byte
	for rows.Next() {
		row, err := scanRow(rows, len(t.Columns))
		if err != nil {
			return n, fmt.Errorf("read table %s: %w", t.Name, err)
		}
		if filter != nil && !filter(row) {
			continue
		}
		line = append(line[:0], '[')
		for i, v := range row {
			if i > 0 {
				line = append(line, ',')
			}
			if line, err = appendValue(line, v); err != nil {
				return n, fmt.Errorf("table %s column %s: %w", t.Name, t.Columns[i], err)
			}
		}
		line = append(line, ']', '\n')
		if _, err := bw.Write(line); err != nil {
			return n, err
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return n, fmt.Errorf("read table %s: %w", t.Name, err)
	}
	return n, bw.Flush()
}

func appendValue(b []byte, v any) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return append(b, "null"...), nil
	case int64:
		return strconv.AppendInt(b, x, 10), nil
	case int:
		return strconv.AppendInt(b, int64(x), 10), nil
	case int32:
		return strconv.AppendInt(b, int64(x), 10), nil
	case int16:
		return strconv.AppendInt(b, int64(x), 10), nil
	case bool:
		if x {
			return append(b, '1'), nil
		}
		return append(b, '0'), nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, errors.New("float value is not finite")
		}
		s := strconv.FormatFloat(x, 'g', -1, 64)
		b = append(b, s...)
		if !strings.ContainsAny(s, ".eE") {
			b = append(b, ".0"...)
		}
		return b, nil
	case string:
		return appendString(b, x)
	case []byte:
		enc, err := json.Marshal(struct {
			B64 string `json:"b64"`
		}{base64.StdEncoding.EncodeToString(x)})
		return append(b, enc...), err
	default:
		return nil, fmt.Errorf("unsupported value type %T", v)
	}
}

func appendString(b []byte, s string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return append(b, bytes.TrimSuffix(buf.Bytes(), []byte("\n"))...), nil
}

// decodeRow turns one JSONL row into values for ExecContext.
func decodeRow(line []byte, n int) ([]any, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var raw []any
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	if len(raw) != n {
		return nil, fmt.Errorf("row has %d values, want %d", len(raw), n)
	}
	for i, v := range raw {
		switch x := v.(type) {
		case nil, string:
		case json.Number:
			s := x.String()
			if strings.ContainsAny(s, ".eE") {
				f, err := strconv.ParseFloat(s, 64)
				if err != nil {
					return nil, err
				}
				raw[i] = f
			} else {
				n, err := strconv.ParseInt(s, 10, 64)
				if err != nil {
					return nil, err
				}
				raw[i] = n
			}
		case map[string]any:
			s, ok := x["b64"].(string)
			if !ok || len(x) != 1 {
				return nil, errors.New("unsupported object value")
			}
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				return nil, err
			}
			raw[i] = b
		default:
			return nil, fmt.Errorf("unsupported value type %T", v)
		}
	}
	return raw, nil
}

type execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// insertRows writes rows in statements of up to 100 rows. merge adds ON CONFLICT DO NOTHING.
func insertRows(ctx context.Context, tx execer, d config.DBDriver, t Table, rows [][]any, merge bool) error {
	for len(rows) > 0 {
		n := min(len(rows), insertBatchRows)
		var sb strings.Builder
		sb.WriteString("INSERT INTO " + quote(t.Name) + " (" + t.columnList() + ") VALUES ")
		ph := "(" + strings.TrimSuffix(strings.Repeat("?, ", len(t.Columns)), ", ") + ")"
		args := make([]any, 0, n*len(t.Columns))
		for i := 0; i < n; i++ {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(ph)
			args = append(args, rows[i]...)
		}
		if merge {
			sb.WriteString(" ON CONFLICT DO NOTHING")
		}
		if _, err := tx.ExecContext(ctx, store.Rebind(d, sb.String()), args...); err != nil {
			return fmt.Errorf("insert into %s: %w", t.Name, err)
		}
		rows = rows[n:]
	}
	return nil
}

// LoadTable reads one table dumped by [DumpTable] into tx. The file must have the same set of columns as t (in any
// order).
func LoadTable(ctx context.Context, tx *sql.Tx, d config.DBDriver, t Table, r io.Reader) (int64, error) {
	if err := t.validate(); err != nil {
		return 0, err
	}
	br := bufio.NewReaderSize(r, 64<<10)
	readLine := func() ([]byte, error) {
		line, err := br.ReadBytes('\n')
		if len(line) > maxDumpLine {
			return nil, fmt.Errorf("table %s: row is too large", t.Name)
		}
		if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
			return nil, err
		}
		return bytes.TrimSpace(line), nil
	}
	line, err := readLine()
	if err != nil {
		return 0, fmt.Errorf("table %s: read header: %w", t.Name, err)
	}
	var head struct {
		Table   string   `json:"table"`
		Columns []string `json:"columns"`
	}
	if err := json.Unmarshal(line, &head); err != nil {
		return 0, fmt.Errorf("table %s: bad header: %w", t.Name, err)
	}
	if head.Table != t.Name {
		return 0, fmt.Errorf("table %s: file holds table %q", t.Name, head.Table)
	}
	if !sameColumns(head.Columns, t.Columns) {
		return 0, fmt.Errorf("table %s: the backup has %d columns (%s), this version has %d (%s)",
			t.Name, len(head.Columns), strings.Join(head.Columns, ","), len(t.Columns), strings.Join(t.Columns, ","))
	}
	// the same set of columns, maybe in another order (a table rebuilt on one dialect only): insert in file order
	t.Columns = head.Columns
	var (
		n     int64
		batch [][]any
	)
	flush := func() error {
		err := insertRows(ctx, tx, d, t, batch, false)
		batch = batch[:0]
		return err
	}
	for {
		line, err := readLine()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return n, fmt.Errorf("table %s: %w", t.Name, err)
		}
		if len(line) == 0 {
			continue
		}
		row, err := decodeRow(line, len(t.Columns))
		if err != nil {
			return n, fmt.Errorf("table %s row %d: %w", t.Name, n+1, err)
		}
		batch = append(batch, row)
		n++
		if len(batch) == insertBatchRows {
			if err := flush(); err != nil {
				return n, err
			}
		}
	}
	return n, flush()
}

// sameColumns reports whether a and b hold the same column names (order does not matter, no duplicates).
func sameColumns(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[string]bool, len(b))
	for _, c := range b {
		set[c] = true
	}
	for _, c := range a {
		if !set[c] {
			return false
		}
		delete(set, c)
	}
	return true
}

// copyRows streams t from src and passes it on in chunks of up to size rows.
func copyRows(ctx context.Context, src Querier, t Table, size int, emit func(rows [][]any) error) error {
	rows, err := selectRows(ctx, src, t)
	if err != nil {
		return fmt.Errorf("read table %s: %w", t.Name, err)
	}
	defer func() { _ = rows.Close() }()
	var chunk [][]any
	for rows.Next() {
		row, err := scanRow(rows, len(t.Columns))
		if err != nil {
			return fmt.Errorf("read table %s: %w", t.Name, err)
		}
		chunk = append(chunk, row)
		if len(chunk) == size {
			if err := emit(chunk); err != nil {
				return err
			}
			chunk = nil
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read table %s: %w", t.Name, err)
	}
	if len(chunk) > 0 {
		return emit(chunk)
	}
	return nil
}

// ReplaceTables replaces the content of tables in dst with the content of src (Ruling 8b). tables must be in parent
// first order and include the SkipTables of the set: they are emptied but not filled. MergeTables are not emptied;
// rows of src are added when their key is new. dst is a live transaction; on Postgres src must be another database.
func ReplaceTables(ctx context.Context, src Querier, dst *sql.Tx, d config.DBDriver, tables []Table) error {
	for _, t := range tables {
		if err := t.validate(); err != nil {
			return err
		}
	}
	for i := len(tables) - 1; i >= 0; i-- {
		t := tables[i]
		if MergeTables[t.Name] {
			continue
		}
		if _, err := dst.ExecContext(ctx, "DELETE FROM "+quote(t.Name)); err != nil {
			return fmt.Errorf("empty table %s: %w", t.Name, err)
		}
	}
	for _, t := range tables {
		if _, skip := SkipTables[t.Name]; skip {
			continue
		}
		merge := MergeTables[t.Name]
		err := copyRows(ctx, src, t, insertBatchRows, func(rows [][]any) error {
			return insertRows(ctx, dst, d, t, rows, merge)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// CopyTablesChunked replaces the tables like [ReplaceTables], but not atomically: deletes and inserts run in
// separate exec calls of at most 5000 rows each. exec runs fn in one transaction on the destination writer.
// The daily salts of an_kv stay.
func CopyTablesChunked(ctx context.Context, src Querier,
	exec func(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error,
	d config.DBDriver, tables []Table) error {
	for _, t := range tables {
		if err := t.validate(); err != nil {
			return err
		}
	}
	rowRef := "rowid"
	if d == config.DriverPostgres {
		rowRef = "ctid"
	}
	for i := len(tables) - 1; i >= 0; i-- {
		t := tables[i]
		where := ""
		if t.Name == "an_kv" {
			where = ` WHERE "key" NOT LIKE 'salt:%'`
		}
		stmt := fmt.Sprintf("DELETE FROM %s WHERE %s IN (SELECT %s FROM %s%s LIMIT %d)",
			quote(t.Name), rowRef, rowRef, quote(t.Name), where, chunkRows)
		for {
			var n int64
			err := exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
				res, err := tx.ExecContext(ctx, stmt)
				if err != nil {
					return err
				}
				n, err = res.RowsAffected()
				return err
			})
			if err != nil {
				return fmt.Errorf("empty table %s: %w", t.Name, err)
			}
			if n == 0 {
				break
			}
		}
	}
	for _, t := range tables {
		keep := DumpFilter(t) // the kept live salts must not meet salts of the source
		err := copyRows(ctx, src, t, chunkRows, func(rows [][]any) error {
			if keep != nil {
				rows = slices.DeleteFunc(rows, func(r []any) bool { return !keep(r) })
				if len(rows) == 0 {
					return nil
				}
			}
			return exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
				return insertRows(ctx, tx, d, t, rows, false)
			})
		})
		if err != nil {
			return err
		}
	}
	return nil
}
