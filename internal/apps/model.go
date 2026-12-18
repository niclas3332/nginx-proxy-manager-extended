// Package apps stores and runs Node.js and PHP apps, each under its own uid in the sandbox.
package apps

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// RuntimeKind is the language runtime of an app.
type RuntimeKind string

const (
	RuntimeNode RuntimeKind = "node"
	RuntimePHP  RuntimeKind = "php"
)

// Config is the stored app configuration (config_json). Every field has a snake_case json tag:
// hosts.AppTargets decodes php.document_root and php.upload_max_mb with a local struct.
type Config struct {
	StartCommand  string `json:"start_command"` // Node only, default "npm start"
	BuildCommand  string `json:"build_command"` // optional
	HealthPath    string `json:"health_path"`   // Node only, default "/"
	RestartPolicy string `json:"restart_policy"`

	StartTimeoutSeconds int `json:"start_timeout_seconds"`
	StopTimeoutSeconds  int `json:"stop_timeout_seconds"`

	ConnectPorts []int `json:"connect_ports"` // nil = default [80, 443]; empty = none (DNS port 53 is always allowed)

	Limits struct {
		Processes  int `json:"processes"`
		OpenFiles  int `json:"open_files"`
		FileSizeMB int `json:"file_size_mb"`
	} `json:"limits"`

	MemoryWarnMB       int `json:"memory_warn_mb"`  // 0 = off
	MemoryLimitMB      int `json:"memory_limit_mb"` // 0 = off
	MemoryLimitSeconds int `json:"memory_limit_seconds"`

	// MaxBodyMB is the largest request body nginx passes to a Node.js app (client_max_body_size), 1–10240 MiB; 1 is
	// nginx's default. Node only (PHP uses php.upload_max_mb); an app stored before v1.1 reads 0 = 1.
	MaxBodyMB int `json:"max_body_mb"`

	// PreviewMemoryMB is the memory limit of every preview instance of the app; 0 = memory_limit_mb of the app.
	PreviewMemoryMB int `json:"preview_memory_mb"`
	// PreviewConnectPorts are the outgoing TCP ports of preview instances and preview builds; nil or empty = the
	// app's connect_ports.
	PreviewConnectPorts []int `json:"preview_connect_ports"`

	PHP struct {
		DocumentRoot        string `json:"document_root"` // relative to the app folder; "" = the app folder itself
		MaxChildren         int    `json:"max_children"`
		MemoryLimitMB       int    `json:"memory_limit_mb"`
		UploadMaxMB         int    `json:"upload_max_mb"`
		MaxExecutionSeconds int    `json:"max_execution_seconds"`
	} `json:"php"` // PHP only

	KeepVersions int `json:"keep_versions"`
}

// Restart policies.
const (
	RestartAlways    = "always"
	RestartOnFailure = "on-failure"
)

// EnvVar is one app environment variable. Secret values are write-only in the API.
// Preview variables are also given to preview builds and preview instances, which get no other variable (P14
// Ruling 20: branch code never sees a production secret unless the owner opts the variable in).
type EnvVar struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Secret  bool   `json:"secret"`
	Preview bool   `json:"preview,omitempty"`
}

// App is one app. An empty ActiveVersionID or PreviousVersionID means none; Port 0 means no port allocated.
type App struct {
	ID, Name                           string
	UID, Port                          int
	Runtime                            RuntimeKind
	RuntimeVersion                     string
	Config                             Config
	Env                                []EnvVar
	DesiredState, StopReason           string
	ActiveVersionID, PreviousVersionID string
	NextNumber                         int
	DiskBytes                          int64
	CreatedAt, UpdatedAt               time.Time
}

// Preview is one app preview instance (P14). It runs as its own UID from the app uid range (Ruling P14-U). An empty
// VersionID is a preview whose first deploy has not finished; Port 0 means no port stored yet. State is the state of
// its supervisor (stopped when none runs).
type Preview struct {
	AppID, Slug, Branch, VersionID string
	UID, Port                      int
	State                          State
	UpdatedAt                      time.Time
}

// Version is one uploaded copy of an app. Zero times mean "not yet" / "never".
type Version struct {
	ID, AppID                                               string
	Number                                                  int
	Source                                                  sites.Source
	SourceRef, Label, Status, Stage, Error                  string
	Files                                                   int
	SizeBytes                                               int64
	SHA256, CreatedBy                                       string
	PreviewSlug                                             string // non-empty: a preview version (not counted by keep-N)
	BuildStartedAt, BuildFinishedAt, CreatedAt, ActivatedAt time.Time
}

// MetricRow is one stored minute of an app's resource use (table app_metrics).
type MetricRow struct {
	AppID        string
	TS           time.Time // start of the minute
	RSSAvg       int64
	RSSMax       int64
	CPURatioAvg  float64
	ProcessesMax int
}

// MetricPoint is one aggregated bucket of MetricRows: average of the averages, maximum of the maximums.
type MetricPoint struct {
	Time         time.Time // start of the bucket
	RSSAvg       int64
	RSSMax       int64
	CPURatioAvg  float64
	ProcessesMax int
}

// Settings are the global app settings (kv apps.settings).
type Settings struct {
	GuardEnabled        bool `json:"guard_enabled"`
	GuardPercent        int  `json:"guard_percent"`
	BuildTimeoutMinutes int  `json:"build_timeout_minutes"`
}

// DefaultSettings returns the settings used while none are stored.
func DefaultSettings() Settings {
	return Settings{GuardEnabled: true, GuardPercent: 90, BuildTimeoutMinutes: 30}
}

// Validate checks the settings: guard_percent 50–99 (Ruling 23), build_timeout_minutes 1–240. Errors are
// *hosts.ValidationError.
func (st Settings) Validate() error {
	if st.GuardPercent < 50 || st.GuardPercent > 99 {
		return &hosts.ValidationError{Field: "guard_percent", Reason: "must be between 50 and 99"}
	}
	if st.BuildTimeoutMinutes < 1 || st.BuildTimeoutMinutes > 240 {
		return &hosts.ValidationError{Field: "build_timeout_minutes", Reason: "must be between 1 and 240"}
	}
	return nil
}

const (
	UIDBase   = 200000 // app uid = gid = UIDBase + slot
	MaxApps   = 200
	PortFirst = 20000
	PortLast  = 20999
)

const maxSlot = 9999

var (
	ErrNotFound        = errors.New("app not found")
	ErrVersionNotFound = errors.New("version not found")
	ErrPreviewNotFound = errors.New("preview not found")
	ErrNameTaken       = errors.New("app name already in use")
	ErrInUse           = errors.New("app is in use")
	ErrBusy            = errors.New("another operation is running for this app")
	ErrRunning         = errors.New("the runtime of a running app cannot change") // 409 app_busy
	ErrVersionActive   = errors.New("version is active")
	ErrNoPrevious      = errors.New("no previous version")
	ErrNotReady        = errors.New("version is not ready")
	ErrBuildBusy       = errors.New("too many builds are queued")
	ErrDisabled        = errors.New("apps are disabled")
)

// DefaultConfig returns a config with every default set, including php.document_root "public"
// (Normalize keeps an empty document root, because "" is a valid choice).
func DefaultConfig(kind RuntimeKind) Config {
	var c Config
	c.PHP.DocumentRoot = "public"
	c.applyDefaults(kind)
	return c
}

func (c *Config) applyDefaults(kind RuntimeKind) {
	if kind == RuntimeNode {
		if c.StartCommand == "" {
			c.StartCommand = "npm start"
		}
		if c.HealthPath == "" {
			c.HealthPath = "/"
		}
	}
	if c.RestartPolicy == "" {
		c.RestartPolicy = RestartAlways
	}
	def := func(p *int, v int) {
		if *p == 0 {
			*p = v
		}
	}
	def(&c.StartTimeoutSeconds, 60)
	def(&c.StopTimeoutSeconds, 10)
	if c.ConnectPorts == nil {
		c.ConnectPorts = []int{80, 443}
	}
	def(&c.Limits.Processes, 256)
	def(&c.Limits.OpenFiles, 4096)
	def(&c.Limits.FileSizeMB, 1024)
	def(&c.MemoryLimitSeconds, 30)
	if kind == RuntimeNode {
		def(&c.MaxBodyMB, 1)
	}
	if kind == RuntimePHP {
		def(&c.PHP.MaxChildren, 5)
		def(&c.PHP.MemoryLimitMB, 256)
		def(&c.PHP.UploadMaxMB, 32)
		def(&c.PHP.MaxExecutionSeconds, 60)
	}
	def(&c.KeepVersions, 5)
}

const maxCommandBytes = 4096

var docRootRe = regexp.MustCompile(`^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`)

// Normalize fills zero values with the defaults and validates the config for kind. Fields that do not apply to
// kind are cleared (Node: the php block; PHP: start_command and health_path, php-fpm is started and probed instead).
// The admin port (adminPort > 0) is refused in connect_ports. Errors are *hosts.ValidationError.
func (c *Config) Normalize(kind RuntimeKind, adminPort int) error {
	switch kind {
	case RuntimeNode:
		c.PHP = Config{}.PHP
	case RuntimePHP:
		c.StartCommand, c.HealthPath, c.MaxBodyMB = "", "", 0
	default:
		return &hosts.ValidationError{Field: "runtime", Reason: "must be node or php"}
	}
	c.applyDefaults(kind)

	for _, f := range []struct {
		field, cmd string
	}{{"start_command", c.StartCommand}, {"build_command", c.BuildCommand}} {
		if len(f.cmd) > maxCommandBytes || !utf8.ValidString(f.cmd) || strings.ContainsRune(f.cmd, 0) {
			return &hosts.ValidationError{Field: f.field, Reason: "must be valid UTF-8 without NUL and at most 4096 bytes"}
		}
	}
	if kind == RuntimeNode {
		if strings.TrimSpace(c.StartCommand) == "" {
			return &hosts.ValidationError{Field: "start_command", Reason: "must not be empty"}
		}
		if err := validateHealthPath(c.HealthPath); err != nil {
			return err
		}
	}
	if c.RestartPolicy != RestartAlways && c.RestartPolicy != RestartOnFailure {
		return &hosts.ValidationError{Field: "restart_policy", Reason: "must be always or on-failure"}
	}

	ranges := []intRange{
		{"start_timeout_seconds", c.StartTimeoutSeconds, 5, 600, false},
		{"stop_timeout_seconds", c.StopTimeoutSeconds, 1, 60, false},
		{"limits.processes", c.Limits.Processes, 16, 4096, false},
		{"limits.open_files", c.Limits.OpenFiles, 256, 65536, false},
		{"limits.file_size_mb", c.Limits.FileSizeMB, 1, 102400, false},
		{"memory_warn_mb", c.MemoryWarnMB, 1, 65536, true},
		{"memory_limit_mb", c.MemoryLimitMB, 32, 65536, true},
		{"memory_limit_seconds", c.MemoryLimitSeconds, 5, 600, false},
		{"preview_memory_mb", c.PreviewMemoryMB, 32, 65536, true},
		{"keep_versions", c.KeepVersions, 1, 20, false},
	}
	if kind == RuntimeNode {
		ranges = append(ranges, intRange{"max_body_mb", c.MaxBodyMB, 1, 10240, false})
	}
	if kind == RuntimePHP {
		ranges = append(ranges,
			intRange{"php.max_children", c.PHP.MaxChildren, 1, 50, false},
			intRange{"php.memory_limit_mb", c.PHP.MemoryLimitMB, 16, 4096, false},
			intRange{"php.upload_max_mb", c.PHP.UploadMaxMB, 1, 1024, false},
			intRange{"php.max_execution_seconds", c.PHP.MaxExecutionSeconds, 1, 3600, false},
		)
	}
	for _, r := range ranges {
		if r.zeroOff && r.v == 0 {
			continue
		}
		if r.v < r.min || r.v > r.max {
			reason := fmt.Sprintf("must be between %d and %d", r.min, r.max)
			if r.zeroOff {
				reason = fmt.Sprintf("must be 0 (off) or between %d and %d", r.min, r.max)
			}
			return &hosts.ValidationError{Field: r.field, Reason: reason}
		}
	}

	if len(c.ConnectPorts) > 32 {
		return &hosts.ValidationError{Field: "connect_ports", Reason: "must list at most 32 ports"}
	}
	for _, p := range c.ConnectPorts {
		if p < 1 || p > 65535 {
			return &hosts.ValidationError{Field: "connect_ports", Reason: "ports must be between 1 and 65535"}
		}
		if adminPort > 0 && p == adminPort {
			return &hosts.ValidationError{Field: "connect_ports", Reason: fmt.Sprintf("must not contain the admin port %d", adminPort)}
		}
	}
	ports := slices.Clone(c.ConnectPorts)
	slices.Sort(ports)
	c.ConnectPorts = slices.Compact(ports)

	if len(c.PreviewConnectPorts) == 0 {
		c.PreviewConnectPorts = nil // the app's connect_ports
	}
	if len(c.PreviewConnectPorts) > 32 {
		return &hosts.ValidationError{Field: "preview_connect_ports", Reason: "must list at most 32 ports"}
	}
	for _, p := range c.PreviewConnectPorts {
		if p < 1 || p > 65535 {
			return &hosts.ValidationError{Field: "preview_connect_ports", Reason: "ports must be between 1 and 65535"}
		}
		if adminPort > 0 && p == adminPort {
			return &hosts.ValidationError{Field: "preview_connect_ports", Reason: fmt.Sprintf("must not contain the admin port %d", adminPort)}
		}
	}
	if c.PreviewConnectPorts != nil {
		ports = slices.Clone(c.PreviewConnectPorts)
		slices.Sort(ports)
		c.PreviewConnectPorts = slices.Compact(ports)
	}

	if kind == RuntimePHP && c.PHP.DocumentRoot != "" {
		d := c.PHP.DocumentRoot
		if len(d) > 255 || !docRootRe.MatchString(d) || path.Clean(d) != d || slices.Contains(strings.Split(d, "/"), "..") || slices.Contains(strings.Split(d, "/"), ".") {
			return &hosts.ValidationError{Field: "php.document_root", Reason: "must be a relative folder like public or web/public (letters, digits, '.', '_', '-', no '..')"}
		}
	}
	return nil
}

// intRange is one numeric config field with its allowed range; zeroOff allows 0 as "off".
type intRange struct {
	field    string
	v        int
	min, max int
	zeroOff  bool
}

func validateHealthPath(p string) error {
	bad := &hosts.ValidationError{Field: "health_path", Reason: "must start with / and contain only printable ASCII without spaces (at most 512 characters)"}
	if len(p) > 512 || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return bad
	}
	for i := 0; i < len(p); i++ {
		if p[i] <= ' ' || p[i] >= 0x7f || p[i] == '#' {
			return bad
		}
	}
	if _, err := url.ParseRequestURI(p); err != nil {
		return bad
	}
	return nil
}

const (
	maxEnvVars       = 100
	maxEnvValueBytes = 32 << 10
	maxEnvTotalBytes = 256 << 10
)

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

var reservedEnv = map[string]bool{"PORT": true, "HOST": true, "HOSTNAME": true, "HOME": true, "TMPDIR": true, "PATH": true}

// ValidateEnv checks an app environment (Ruling 20): at most 100 unique names matching
// ^[A-Za-z_][A-Za-z0-9_]{0,127}$, not reserved (PORT, HOST, HOSTNAME, HOME, TMPDIR, PATH, prefix NPME_), values valid
// UTF-8 without NUL and at most 32 KiB, names and values together at most 256 KiB. PHP values are written into the
// php-fpm config (Ruling 22) and must be read back unchanged (iniSafe: no '"', line break, "${", "\\", "\$" or
// trailing backslash). Reasons name the variable, never its value.
func ValidateEnv(env []EnvVar, kind RuntimeKind) error {
	if len(env) > maxEnvVars {
		return &hosts.ValidationError{Field: "env", Reason: "must have at most 100 variables"}
	}
	seen := make(map[string]bool, len(env))
	total := 0
	for _, e := range env {
		if !envNameRe.MatchString(e.Name) {
			return &hosts.ValidationError{Field: "env", Reason: fmt.Sprintf("name %q must start with a letter or _ and contain only letters, digits and _ (at most 128 characters)", truncate(e.Name, 130))}
		}
		if reservedEnv[e.Name] || strings.HasPrefix(e.Name, "NPME_") {
			return &hosts.ValidationError{Field: "env", Reason: fmt.Sprintf("%s is set by npme (reserved: PORT, HOST, HOSTNAME, HOME, TMPDIR, PATH and names starting with NPME_)", e.Name)}
		}
		if seen[e.Name] {
			return &hosts.ValidationError{Field: "env", Reason: fmt.Sprintf("%s is listed twice", e.Name)}
		}
		seen[e.Name] = true
		if len(e.Value) > maxEnvValueBytes || !utf8.ValidString(e.Value) || strings.ContainsRune(e.Value, 0) {
			return &hosts.ValidationError{Field: "env", Reason: fmt.Sprintf("value of %s must be valid UTF-8 without NUL and at most 32 KiB", e.Name)}
		}
		if kind == RuntimePHP && !iniSafe(e.Value) {
			return &hosts.ValidationError{Field: "env", Reason: fmt.Sprintf("value of %s cannot be used in a PHP app (%s)", e.Name, iniRule)}
		}
		total += len(e.Name) + len(e.Value)
	}
	if total > maxEnvTotalBytes {
		return &hosts.ValidationError{Field: "env", Reason: "names and values together must be at most 256 KiB"}
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
