package config

import (
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(env(nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DataDir != "/data" {
		t.Errorf("DataDir = %q", cfg.DataDir)
	}
	if cfg.DBDriver != DriverSQLite {
		t.Errorf("DBDriver = %q", cfg.DBDriver)
	}
	if cfg.DBDSN != "file:/data/config.db" {
		t.Errorf("DBDSN = %q", cfg.DBDSN)
	}
	if cfg.AdminListen != ":8081" {
		t.Errorf("AdminListen = %q", cfg.AdminListen)
	}
	if cfg.AdminAllow != nil {
		t.Errorf("AdminAllow = %v, want nil", cfg.AdminAllow)
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Errorf("LogLevel = %v", cfg.LogLevel)
	}
	if !cfg.Analytics || !cfg.GeoIP || cfg.MetricsPublic {
		t.Errorf("Analytics = %v, GeoIP = %v, MetricsPublic = %v", cfg.Analytics, cfg.GeoIP, cfg.MetricsPublic)
	}
	if cfg.ImportPath != "/import" {
		t.Errorf("ImportPath = %q", cfg.ImportPath)
	}
	cfg, err = Load(env(map[string]string{"NPME_IMPORT_PATH": "/mnt/npm"}))
	if err != nil || cfg.ImportPath != "/mnt/npm" {
		t.Errorf("NPME_IMPORT_PATH set: ImportPath = %q, err = %v", cfg.ImportPath, err)
	}
}

func TestLoadAnalyticsErrors(t *testing.T) {
	for name, m := range map[string]map[string]string{
		"maxmind account without key": {"NPME_MAXMIND_ACCOUNT_ID": "123456"},
		"metrics public yes":          {"NPME_METRICS_PUBLIC": "yes"},
	} {
		if _, err := Load(env(m)); err == nil {
			t.Errorf("%s: Load succeeded, want an error", name)
		}
	}
}

func TestLoadPostgresRequiresDSN(t *testing.T) {
	_, err := Load(env(map[string]string{"NPME_DB_DRIVER": "postgres"}))
	if err == nil || !strings.Contains(err.Error(), "NPME_DB_DSN is required") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadUnknownDriver(t *testing.T) {
	_, err := Load(env(map[string]string{"NPME_DB_DRIVER": "mysql"}))
	if err == nil || !strings.Contains(err.Error(), `unsupported NPME_DB_DRIVER "mysql"`) {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadLists(t *testing.T) {
	cfg, err := Load(env(map[string]string{
		"NPME_ADMIN_ALLOW":     " 10.0.0.0/8 , 100.64.0.0/10",
		"NPME_ADMIN_HOSTNAMES": " a.example.com , b.example.com",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := []string{"10.0.0.0/8", "100.64.0.0/10"}; !reflect.DeepEqual(cfg.AdminAllow, want) {
		t.Errorf("AdminAllow = %v", cfg.AdminAllow)
	}
	if want := []string{"a.example.com", "b.example.com"}; !reflect.DeepEqual(cfg.AdminHostnames, want) {
		t.Errorf("AdminHostnames = %v", cfg.AdminHostnames)
	}
}

func TestLoadDataDirChangesSQLiteDSN(t *testing.T) {
	cfg, err := Load(env(map[string]string{"NPME_DATA_DIR": "/tmp/x"}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DBDSN != "file:/tmp/x/config.db" {
		t.Errorf("DBDSN = %q", cfg.DBDSN)
	}
}
