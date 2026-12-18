package npmimport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type row map[string]any

func dbErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrDatabase, fmt.Sprintf(format, a...))
}

// OpenSQLite opens an NPM SQLite file read-only.
func OpenSQLite(path string) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Opaque: (&url.URL{Path: path}).EscapedPath()}
	u.RawQuery = url.Values{"mode": {"ro"}, "_pragma": {"query_only(1)"}}.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, dbErr("open sqlite: %v", err)
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, dbErr("open sqlite: %v", err)
	}
	return db, nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// isPrivateHost reports whether host is a private address: loopback, private (RFC 1918, ULA), link-local or CGNAT
// (100.64.0.0/10), a single-label name (a Docker container name) or a name that resolves only to such addresses. A
// name that does not resolve counts as private (the connection fails anyway; the old behaviour stays).
func isPrivateHost(ctx context.Context, host string) bool {
	private := func(a netip.Addr) bool {
		a = a.Unmap()
		return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() || cgnat.Contains(a)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return private(a)
	}
	if !strings.Contains(strings.TrimSuffix(host, "."), ".") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(lctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return true
	}
	for _, a := range addrs {
		if !private(a) {
			return false
		}
	}
	return true
}

// tlsMode returns the TLS mode of c: c.TLS, or for "" TLSOff on a private address and TLSVerify otherwise.
func tlsMode(ctx context.Context, c DBConn) string {
	if c.TLS != "" {
		return c.TLS
	}
	if isPrivateHost(ctx, c.Host) {
		return TLSOff
	}
	return TLSVerify
}

// tlsConfig returns the TLS config of a required-TLS mode (nil for TLSOff).
func tlsConfig(mode string, c DBConn) (*tls.Config, error) {
	switch mode {
	case TLSOff:
		return nil, nil
	case TLSVerify:
		return &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}, nil
	case TLSCA:
		if strings.TrimSpace(c.CAPEM) == "" {
			return nil, dbErr("TLS with a CA needs the CA certificate (PEM)")
		}
		if len(c.CAPEM) > MaxCAPEM {
			return nil, dbErr("the CA certificate must be at most 64 KiB")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(c.CAPEM)) {
			return nil, dbErr("the CA certificate is not a PEM certificate")
		}
		return &tls.Config{ServerName: c.Host, RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
	case TLSSkipVerify:
		return &tls.Config{ServerName: c.Host, InsecureSkipVerify: true}, nil //nolint:gosec // chosen explicitly, labelled insecure
	}
	return nil, dbErr("unknown TLS mode %q", mode)
}

// OpenServer connects to a MySQL/MariaDB or PostgreSQL server. The password never goes into a DSN string.
// The connection uses the TLS mode of c (see DBConn.TLS).
func OpenServer(ctx context.Context, c DBConn) (*sql.DB, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	mode := tlsMode(ctx, c)
	tc, err := tlsConfig(mode, c)
	if err != nil {
		return nil, err
	}
	var db *sql.DB
	switch c.Engine {
	case "mysql":
		cfg := mysql.NewConfig()
		cfg.User = c.User
		cfg.Passwd = c.Password
		cfg.Net = "tcp"
		cfg.Addr = net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
		cfg.DBName = c.Name
		cfg.Timeout = 10 * time.Second
		cfg.ReadTimeout = 30 * time.Second
		cfg.WriteTimeout = 30 * time.Second
		cfg.TLS = tc // nil = no TLS
		conn, err := mysql.NewConnector(cfg)
		if err != nil {
			return nil, dbErr("mysql config: %v", err)
		}
		db = sql.OpenDB(conn)
	case "postgres":
		cfg, err := pgx.ParseConfig("")
		if err != nil {
			return nil, dbErr("postgres config: %v", err)
		}
		cfg.Host = c.Host
		cfg.Port = uint16(c.Port)
		cfg.User = c.User
		cfg.Password = c.Password
		cfg.Database = c.Name
		cfg.ConnectTimeout = 10 * time.Second
		// ParseConfig("") reads PG* env vars and .pgpass: every connection field is overwritten here.
		if tc == nil {
			// TLSOff keeps the old behaviour, like sslmode=prefer: TLS without certificate verification, plaintext fallback.
			cfg.TLSConfig = &tls.Config{InsecureSkipVerify: true, ServerName: c.Host} //nolint:gosec // sslmode=prefer semantics
			cfg.Fallbacks = []*pgconn.FallbackConfig{{Host: c.Host, Port: uint16(c.Port)}}
		} else {
			cfg.TLSConfig = tc // required, no plaintext fallback
			cfg.Fallbacks = nil
		}
		cfg.RuntimeParams = map[string]string{"default_transaction_read_only": "on"}
		db = stdlib.OpenDB(*cfg)
	default:
		return nil, dbErr("unknown engine %q", c.Engine)
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, dbErr("connect to %s server: %s", c.Engine, redact(err.Error(), c.Password))
	}
	return db, nil
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "***")
}

func isMissingTable(err error) bool {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code == "42P01"
	}
	var my *mysql.MySQLError
	if errors.As(err, &my) {
		return my.Number == 1146
	}
	return strings.Contains(err.Error(), "no such table")
}

func readTable(ctx context.Context, db *sql.DB, table string, required bool) ([]row, error) {
	rs, err := db.QueryContext(ctx, "SELECT * FROM "+table)
	if err != nil {
		if ctx.Err() != nil {
			return nil, dbErr("table %s: %v", table, ctx.Err())
		}
		if isMissingTable(err) {
			if required {
				return nil, dbErr("not an NPM database (table %s is missing)", table)
			}
			return nil, nil
		}
		return nil, dbErr("table %s: %v", table, err)
	}
	defer rs.Close()
	cols, err := rs.Columns()
	if err != nil {
		return nil, dbErr("table %s: %v", table, err)
	}
	var out []row
	for rs.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			return nil, dbErr("table %s: %v", table, err)
		}
		r := make(row, len(cols))
		for i, c := range cols {
			r[strings.ToLower(c)] = vals[i]
		}
		out = append(out, r)
	}
	if err := rs.Err(); err != nil {
		return nil, dbErr("table %s: %v", table, err)
	}
	sort.SliceStable(out, func(i, j int) bool { return asInt(out[i]["id"]) < asInt(out[j]["id"]) })
	return out, nil
}

func asString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []byte:
		return string(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return fmt.Sprint(v)
}

func asInt(v any) int {
	switch x := v.(type) {
	case int64:
		return int(x)
	case int:
		return x
	case float64:
		return int(x)
	case bool:
		if x {
			return 1
		}
		return 0
	case []byte:
		n, _ := strconv.Atoi(strings.TrimSpace(string(x)))
		return n
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	}
	return 0
}

func asBool(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	if s, ok := v.(string); ok {
		return s == "true" || asInt(s) != 0
	}
	if b, ok := v.([]byte); ok {
		return string(b) == "true" || asInt(b) != 0
	}
	return asInt(v) != 0
}

// boolDef returns def when the column is missing or NULL.
func boolDef(r row, col string, def bool) bool {
	if v, ok := r[col]; !ok || v == nil {
		return def
	}
	return asBool(r[col])
}

func strDef(r row, col, def string) string {
	if asString(r[col]) == "" {
		return def
	}
	return asString(r[col])
}

func intDef(r row, col string, def int) int {
	if v, ok := r[col]; !ok || v == nil {
		return def
	}
	return asInt(r[col])
}

func decodeJSON(table string, r row, col string, dst any) error {
	v, ok := r[col]
	if !ok || v == nil {
		return nil
	}
	var raw []byte
	switch x := v.(type) {
	case string:
		raw = []byte(strings.TrimSpace(x))
	case []byte:
		raw = []byte(strings.TrimSpace(string(x)))
	default: // already decoded (NPM API)
		b, err := json.Marshal(v)
		if err != nil {
			return dbErr("invalid JSON in %s.%s (id %d)", table, col, asInt(r["id"]))
		}
		raw = b
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return dbErr("invalid JSON in %s.%s (id %d)", table, col, asInt(r["id"]))
	}
	return nil
}

func domains(table string, r row) ([]string, error) {
	var d []string
	if err := decodeJSON(table, r, "domain_names", &d); err != nil {
		return nil, err
	}
	return d, nil
}

// live drops soft-deleted rows.
func live(rows []row) []row {
	out := rows[:0:0]
	for _, r := range rows {
		if !boolDef(r, "is_deleted", false) {
			out = append(out, r)
		}
	}
	return out
}

type rawLocation struct {
	Path           string `json:"path"`
	ForwardScheme  string `json:"forward_scheme"`
	ForwardHost    string `json:"forward_host"`
	ForwardPort    any    `json:"forward_port"`
	ForwardPath    string `json:"forward_path"`
	AdvancedConfig string `json:"advanced_config"`
	AccessListID   any    `json:"access_list_id"`
}

// ReadDB reads all NPM tables into a snapshot. Soft-deleted rows are skipped.
func ReadDB(ctx context.Context, db *sql.DB, engine string) (Snapshot, error) {
	tables := map[string][]row{}
	for _, t := range []string{"proxy_host", "redirection_host", "dead_host", "stream", "access_list", "access_list_auth", "access_list_client", "certificate"} {
		rows, err := readTable(ctx, db, t, t == "proxy_host")
		if err != nil {
			return Snapshot{}, err
		}
		tables[t] = rows
	}
	return snapshotFromTables(engine, tables)
}

// snapshotFromTables converts the rows of the eight NPM tables (database or API) into a snapshot.
func snapshotFromTables(engine string, tables map[string][]row) (Snapshot, error) {
	snap := Snapshot{Engine: engine}

	for _, r := range live(tables["proxy_host"]) {
		d, err := domains("proxy_host", r)
		if err != nil {
			return Snapshot{}, err
		}
		h := ProxyHost{
			ID: asInt(r["id"]), Domains: d,
			ForwardScheme: strDef(r, "forward_scheme", "http"), ForwardHost: asString(r["forward_host"]),
			ForwardPort: asInt(r["forward_port"]), AccessListID: asInt(r["access_list_id"]), CertificateID: asInt(r["certificate_id"]),
			SSLForced: asBool(r["ssl_forced"]), Caching: asBool(r["caching_enabled"]), BlockExploits: asBool(r["block_exploits"]),
			Websockets: asBool(r["allow_websocket_upgrade"]), HTTP2: asBool(r["http2_support"]),
			HSTS: asBool(r["hsts_enabled"]), HSTSSubdomains: asBool(r["hsts_subdomains"]),
			TrustForwardedProto: asBool(r["trust_forwarded_proto"]), Enabled: boolDef(r, "enabled", true),
			AdvancedConfig: asString(r["advanced_config"]),
		}
		var locs []rawLocation
		if err := decodeJSON("proxy_host", r, "locations", &locs); err != nil {
			return Snapshot{}, err
		}
		for _, l := range locs {
			loc := Location{
				Path: l.Path, ForwardScheme: l.ForwardScheme, ForwardHost: l.ForwardHost, ForwardPort: asInt(l.ForwardPort),
				ForwardPath: l.ForwardPath, AdvancedConfig: l.AdvancedConfig, AccessListID: asInt(l.AccessListID),
			}
			if loc.ForwardScheme == "" {
				loc.ForwardScheme = "http"
			}
			if loc.ForwardPath == "" {
				if i := strings.Index(loc.ForwardHost, "/"); i >= 0 {
					loc.ForwardPath = loc.ForwardHost[i:]
					loc.ForwardHost = loc.ForwardHost[:i]
				}
			}
			h.Locations = append(h.Locations, loc)
		}
		snap.ProxyHosts = append(snap.ProxyHosts, h)
	}

	for _, r := range live(tables["redirection_host"]) {
		d, err := domains("redirection_host", r)
		if err != nil {
			return Snapshot{}, err
		}
		scheme := strDef(r, "forward_scheme", "auto")
		if scheme == "$scheme" {
			scheme = "auto"
		}
		snap.Redirections = append(snap.Redirections, RedirectionHost{
			ID: asInt(r["id"]), Domains: d, ForwardScheme: scheme, ForwardDomain: asString(r["forward_domain_name"]),
			ForwardCode: intDef(r, "forward_http_code", 302), CertificateID: asInt(r["certificate_id"]),
			PreservePath: asBool(r["preserve_path"]), SSLForced: asBool(r["ssl_forced"]), BlockExploits: asBool(r["block_exploits"]),
			HTTP2: asBool(r["http2_support"]), HSTS: asBool(r["hsts_enabled"]), HSTSSubdomains: asBool(r["hsts_subdomains"]),
			Enabled: boolDef(r, "enabled", true), AdvancedConfig: asString(r["advanced_config"]),
		})
	}

	for _, r := range live(tables["dead_host"]) {
		d, err := domains("dead_host", r)
		if err != nil {
			return Snapshot{}, err
		}
		snap.DeadHosts = append(snap.DeadHosts, DeadHost{
			ID: asInt(r["id"]), CertificateID: asInt(r["certificate_id"]), Domains: d,
			SSLForced: asBool(r["ssl_forced"]), HTTP2: asBool(r["http2_support"]),
			HSTS: asBool(r["hsts_enabled"]), HSTSSubdomains: asBool(r["hsts_subdomains"]),
			Enabled: boolDef(r, "enabled", true), AdvancedConfig: asString(r["advanced_config"]),
		})
	}

	for _, r := range live(tables["stream"]) {
		snap.Streams = append(snap.Streams, Stream{
			ID: asInt(r["id"]), IncomingPort: asInt(r["incoming_port"]), ForwardPort: asInt(r["forwarding_port"]),
			CertificateID: asInt(r["certificate_id"]), ForwardHost: asString(r["forwarding_host"]),
			TCP: asBool(r["tcp_forwarding"]), UDP: asBool(r["udp_forwarding"]), Enabled: boolDef(r, "enabled", true),
		})
	}

	listIdx := map[int]int{}
	for _, r := range live(tables["access_list"]) {
		satisfy, ok := r["satisfy_any"]
		if !ok {
			satisfy = r["satify_any"]
		}
		listIdx[asInt(r["id"])] = len(snap.AccessLists)
		snap.AccessLists = append(snap.AccessLists, AccessList{
			ID: asInt(r["id"]), Name: asString(r["name"]), SatisfyAny: asBool(satisfy), PassAuth: boolDef(r, "pass_auth", true),
		})
	}
	for _, r := range tables["access_list_auth"] {
		if i, ok := listIdx[asInt(r["access_list_id"])]; ok {
			snap.AccessLists[i].Users = append(snap.AccessLists[i].Users, AccessUser{Username: asString(r["username"]), Password: asString(r["password"])})
		}
	}
	for _, r := range tables["access_list_client"] {
		if i, ok := listIdx[asInt(r["access_list_id"])]; ok {
			snap.AccessLists[i].Clients = append(snap.AccessLists[i].Clients, AccessClient{Address: asString(r["address"]), Directive: asString(r["directive"])})
		}
	}

	for _, r := range live(tables["certificate"]) {
		d, err := domains("certificate", r)
		if err != nil {
			return Snapshot{}, err
		}
		var meta map[string]any
		if err := decodeJSON("certificate", r, "meta", &meta); err != nil {
			return Snapshot{}, err
		}
		c := Certificate{
			ID: asInt(r["id"]), Provider: asString(r["provider"]), NiceName: asString(r["nice_name"]), Domains: d,
			DNSChallenge: asBool(meta["dns_challenge"]), DNSProvider: asString(meta["dns_provider"]),
			DNSCredentials: asString(meta["dns_provider_credentials"]), Email: asString(meta["letsencrypt_email"]),
			KeyType: asString(meta["key_type"]), CertPEM: asString(meta["certificate"]),
			IntermediatePEM: asString(meta["intermediate_certificate"]), KeyPEM: asString(meta["certificate_key"]),
		}
		snap.Certificates = append(snap.Certificates, c)
	}
	return snap, nil
}
