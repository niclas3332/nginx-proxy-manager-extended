// Package config loads the process configuration from environment variables.
package config

import (
	"fmt"
	"log/slog"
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
}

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
	}

	switch cfg.DBDriver {
	case DriverSQLite:
		if cfg.DBDSN == "" {
			cfg.DBDSN = "file:" + strings.TrimRight(cfg.DataDir, "/") + "/config.db"
		}
	case DriverPostgres:
		if cfg.DBDSN == "" {
			return Config{}, fmt.Errorf("NPME_DB_DSN is required when NPME_DB_DRIVER is postgres")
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
