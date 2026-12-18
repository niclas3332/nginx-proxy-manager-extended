// Package config loads the process configuration from environment variables.
package config

import (
	"bufio"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type DBDriver string

const (
	DriverSQLite   DBDriver = "sqlite"
	DriverPostgres DBDriver = "postgres"
)

type Config struct {
	DataDir        string
	DBDriver       DBDriver
	DBDSN          string
	AdminListen    string
	AdminAllow     []string // nil means "use the default allowlist"
	AdminHostnames []string
	MasterKey      string
	MasterKeyFile  string
	LogLevel       slog.Level

	HTTPPort     int    // public HTTP port of nginx
	HTTPSPort    int    // public HTTPS port of nginx
	ACMECAURL    string // ACME directory for all certificates; "" = Let's Encrypt
	NginxBin     string // nginx binary
	StreamModule string // path of ngx_stream_module.so; "" = no stream hosts
	Resolver     string // DNS resolver for upstreams given by name; "" = none
	RunDir       string // nginx pid, temp paths and cache
	Nginx        bool   // false (NPME_NGINX=off): no nginx, admin API only

	Analytics         bool   // false (NPME_ANALYTICS=off): no analytics database, metrics still count
	GeoIP             bool   // false (NPME_GEOIP=off): no GeoIP downloads, existing files still load
	MaxMindAccountID  string // with MaxMindLicenseKey: GeoLite2 instead of DB-IP Lite
	MaxMindLicenseKey string // secret: never log it
	MetricsPublic     bool   // NPME_METRICS_PUBLIC=1: /metrics without authentication

	UpdateCheck bool // false (NPME_UPDATE_CHECK=off): no daily request to GitHub, wins over the stored setting

	ImportPath string // NPME_IMPORT_PATH: folder with NPM's data for the NPM importer (mounted read-only)

	Apps bool // NPME_APPS=on: apps mode (Node.js and PHP apps); default off

	SecurityScan bool // false (NPME_SECURITY_SCAN=off): no request to OSV.dev, wins over the stored setting

	BackupDir string // NPME_BACKUP_DIR: absolute, default <data>/backups
}

const defaultStreamModule = "/usr/lib/nginx/modules/ngx_stream_module.so"

// Load reads the configuration using getenv (usually os.Getenv).
func Load(getenv func(string) string) (Config, error) {
	cfg := Config{
		DataDir:        valueOr(getenv("NPME_DATA_DIR"), "/data"),
		DBDriver:       DBDriver(valueOr(getenv("NPME_DB_DRIVER"), string(DriverSQLite))),
		DBDSN:          getenv("NPME_DB_DSN"),
		AdminListen:    valueOr(getenv("NPME_ADMIN_LISTEN"), ":8081"),
		AdminAllow:     splitList(getenv("NPME_ADMIN_ALLOW")),
		AdminHostnames: splitList(getenv("NPME_ADMIN_HOSTNAMES")),
		MasterKey:      getenv("NPME_MASTER_KEY"),
		MasterKeyFile:  getenv("NPME_MASTER_KEY_FILE"),
		NginxBin:       valueOr(getenv("NPME_NGINX_BIN"), "nginx"),
		StreamModule:   getenv("NPME_NGINX_STREAM_MODULE"),
		Resolver:       getenv("NPME_RESOLVER"),
		RunDir:         valueOr(getenv("NPME_RUN_DIR"), "/tmp/npme"),
		ImportPath:     valueOr(getenv("NPME_IMPORT_PATH"), "/import"),
	}
	if cfg.StreamModule == "" {
		if _, err := os.Stat(defaultStreamModule); err == nil {
			cfg.StreamModule = defaultStreamModule
		}
	}
	if cfg.Resolver == "" {
		cfg.Resolver = firstNameserver("/etc/resolv.conf")
	}

	var err error
	if cfg.DBDSN, err = fileOrEnv(getenv, "NPME_DB_DSN"); err != nil {
		return Config{}, err
	}
	if cfg.BackupDir, err = loadBackupDir(getenv("NPME_BACKUP_DIR"), cfg.DataDir, cfg.RunDir); err != nil {
		return Config{}, err
	}
	if cfg.HTTPPort, err = loadPort(getenv, "NPME_HTTP_PORT", "8080"); err != nil {
		return Config{}, err
	}
	if cfg.HTTPSPort, err = loadPort(getenv, "NPME_HTTPS_PORT", "8443"); err != nil {
		return Config{}, err
	}
	if s := getenv("NPME_ACME_CA_URL"); s != "" {
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return Config{}, fmt.Errorf("invalid NPME_ACME_CA_URL %q (use an https URL of an ACME directory)", s)
		}
		cfg.ACMECAURL = s
	}

	switch s := valueOr(getenv("NPME_NGINX"), "on"); s {
	case "on":
		cfg.Nginx = true
	case "off":
	default:
		return Config{}, fmt.Errorf("invalid NPME_NGINX %q (use on or off)", s)
	}
	// Not loadSwitch: apps mode is off unless asked for.
	switch s := valueOr(getenv("NPME_APPS"), "off"); s {
	case "on":
		cfg.Apps = true
	case "off":
	default:
		return Config{}, fmt.Errorf("invalid NPME_APPS %q (use on or off)", s)
	}

	if cfg.Analytics, err = loadSwitch(getenv, "NPME_ANALYTICS"); err != nil {
		return Config{}, err
	}
	if cfg.GeoIP, err = loadSwitch(getenv, "NPME_GEOIP"); err != nil {
		return Config{}, err
	}
	if cfg.UpdateCheck, err = loadSwitch(getenv, "NPME_UPDATE_CHECK"); err != nil {
		return Config{}, err
	}
	if cfg.SecurityScan, err = loadSwitch(getenv, "NPME_SECURITY_SCAN"); err != nil {
		return Config{}, err
	}
	cfg.MaxMindAccountID = strings.TrimSpace(getenv("NPME_MAXMIND_ACCOUNT_ID"))
	if cfg.MaxMindLicenseKey, err = fileOrEnv(getenv, "NPME_MAXMIND_LICENSE_KEY"); err != nil {
		return Config{}, err
	}
	cfg.MaxMindLicenseKey = strings.TrimSpace(cfg.MaxMindLicenseKey)
	if (cfg.MaxMindAccountID == "") != (cfg.MaxMindLicenseKey == "") {
		return Config{}, fmt.Errorf("set both NPME_MAXMIND_ACCOUNT_ID and NPME_MAXMIND_LICENSE_KEY (or NPME_MAXMIND_LICENSE_KEY_FILE), or neither")
	}
	switch s := valueOr(getenv("NPME_METRICS_PUBLIC"), "0"); s {
	case "0":
	case "1":
		cfg.MetricsPublic = true
	default:
		return Config{}, fmt.Errorf("invalid NPME_METRICS_PUBLIC %q (use 0 or 1)", s)
	}

	switch cfg.DBDriver {
	case DriverSQLite:
		if cfg.DBDSN == "" {
			cfg.DBDSN = "file:" + strings.TrimRight(cfg.DataDir, "/") + "/config.db"
		}
	case DriverPostgres:
		if cfg.DBDSN == "" {
			return Config{}, fmt.Errorf("NPME_DB_DSN is required when NPME_DB_DRIVER is postgres (or set NPME_DB_DSN_FILE)")
		}
	default:
		return Config{}, fmt.Errorf("unsupported NPME_DB_DRIVER %q (use sqlite or postgres)", string(cfg.DBDriver))
	}

	if s := getenv("NPME_LOG_LEVEL"); s != "" {
		if err := cfg.LogLevel.UnmarshalText([]byte(s)); err != nil {
			return Config{}, fmt.Errorf("invalid NPME_LOG_LEVEL %q (use debug, info, warn or error)", s)
		}
	}
	return cfg, nil
}

// fileOrEnv returns the value of the env var name, or the content of the file
// named by name+"_FILE" (trailing whitespace removed). Setting both is an error.
// The file content is a secret: errors name the variable and the OS error only.
func fileOrEnv(getenv func(string) string, name string) (string, error) {
	v, path := getenv(name), getenv(name+"_FILE")
	if v != "" && path != "" {
		return "", fmt.Errorf("set %s or %s_FILE, not both", name, name)
	}
	if path == "" {
		return v, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", name, err)
	}
	s := strings.TrimRight(string(b), " \t\r\n")
	if s == "" {
		// an empty secret file must not silently fall back to a default (e.g. the SQLite DSN)
		return "", fmt.Errorf("%s_FILE: file is empty", name)
	}
	return s, nil
}

// firstNameserver returns the first "nameserver" address of a resolv.conf file, or "" if there is none.
// Addresses with a zone (fe80::1%eth0) are skipped: nginx cannot use them.
func firstNameserver(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "nameserver" || strings.Contains(fields[1], "%") {
			continue
		}
		if a, err := netip.ParseAddr(fields[1]); err == nil {
			return a.String()
		}
	}
	return ""
}

// loadBackupDir returns NPME_BACKUP_DIR, default <data>/backups. Another folder must be absolute and outside the data
// folder and NPME_RUN_DIR: npme removes or replaces folders there (import, restore, sites) and the run dir is often RAM.
func loadBackupDir(v, dataDir, runDir string) (string, error) {
	data, err := filepath.Abs(dataDir)
	if err != nil {
		return "", fmt.Errorf("NPME_DATA_DIR: %w", err)
	}
	def := filepath.Join(data, "backups")
	if v == "" {
		return def, nil
	}
	if !filepath.IsAbs(v) {
		return "", fmt.Errorf("invalid NPME_BACKUP_DIR %q (use an absolute path)", v)
	}
	dir := filepath.Clean(v)
	if dir == def {
		return dir, nil
	}
	run, err := filepath.Abs(runDir)
	if err != nil {
		return "", fmt.Errorf("NPME_RUN_DIR: %w", err)
	}
	// compare the real paths (symlinks resolved), in both directions: the backup folder must not be inside the data
	// or run folder, nor contain one of them
	resolved := resolvePath(dir)
	if resolved == resolvePath(def) {
		return dir, nil
	}
	for _, base := range []string{resolvePath(data), resolvePath(run)} {
		inside := func(a, b string) bool {
			rel, err := filepath.Rel(a, b)
			return err == nil && (rel == "." || filepath.IsLocal(rel))
		}
		if inside(base, resolved) || inside(resolved, base) {
			return "", fmt.Errorf("invalid NPME_BACKUP_DIR %q (use %s or a folder outside NPME_DATA_DIR and NPME_RUN_DIR)", v, def)
		}
	}
	return dir, nil
}

// resolvePath returns p with the symlinks of its longest existing part resolved (the rest may not exist yet).
func resolvePath(p string) string {
	rest := ""
	for cur := p; ; cur = filepath.Dir(cur) {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest)
		}
		if filepath.Dir(cur) == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
	}
}

// loadSwitch reads an on|off env var; empty means on.
func loadSwitch(getenv func(string) string, name string) (bool, error) {
	switch s := valueOr(getenv(name), "on"); s {
	case "on":
		return true, nil
	case "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid %s %q (use on or off)", name, s)
	}
}

// loadPort reads a port from 1 to 65535 from the env var name (def if empty).
func loadPort(getenv func(string) string, name, def string) (int, error) {
	port, err := strconv.Atoi(valueOr(getenv(name), def))
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid %s %q (use a port from 1 to 65535)", name, getenv(name))
	}
	return port, nil
}

func valueOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// splitList splits a comma-separated list, trims spaces and drops empty items.
// It returns nil if no item remains.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
