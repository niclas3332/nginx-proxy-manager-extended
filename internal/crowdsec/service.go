package crowdsec

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/blocknet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	settingsKey = "crowdsec.settings"
	keyKey      = "crowdsec.key"
	keyAAD      = "crowdsec_bouncer_key"
	// machine password (alert push) and captcha secret: sealed like the bouncer key (P18 g3a)
	machineKey        = "crowdsec.machine_password"
	machineAAD        = "crowdsec_machine"
	captchaKey        = "crowdsec.captcha_secret"
	captchaAAD        = "crowdsec_captcha"
	maxMachineLen     = 255
	maxSiteKeyLen     = 255
	defaultGrace      = 240
	minGrace          = 5
	maxGrace          = 10080
	defaultAppSecPort = "7422"

	maxURLLen    = 512
	maxKeyLen    = 512
	defaultPoll  = 10
	minPoll      = 10
	maxPoll      = 300
	maxBackoff   = 5 * time.Minute
	eventAfter   = 5 * time.Minute // failing syncs this long publish crowdsec.lapi_unreachable
	checkTimeout = 15 * time.Second
	idleWait     = time.Minute   // disabled or key rejected: local expiry runs, the LAPI is not asked
	fullResync   = 6 * time.Hour // a full sync this often, so deltas cannot drift (LAPI database recreated, cut answer)
	settingsPath = "/settings#crowdsec"
)

// Origins are the decision origins a bouncer can filter by (Ruling 26).
var Origins = []string{"crowdsec", "cscli", "CAPI", "lists", "console"}

// ErrDisabled is returned by SyncNow while CrowdSec is off.
var ErrDisabled = errors.New("crowdsec disabled")

// ErrStoredInvalid: the stored settings cannot be read, so a partial change (SaveCaptcha) has nothing to keep.
var ErrStoredInvalid = errors.New("crowdsec: the stored settings are invalid")

// ErrRateLimited is returned by SyncNow above 6 calls per minute.
var ErrRateLimited = errors.New("too many sync requests, wait a minute")

// errKeyUnreadable: CrowdSec is on but the stored bouncer key cannot be opened (another master key, damaged value).
var errKeyUnreadable = classError("bouncer key unreadable; save the key again")

const (
	syncNowLimit  = 6
	syncNowWindow = time.Minute
)

// CheckError is the error of SaveSettings when the LAPI check failed; Class is a fixed ErrorClass text.
type CheckError struct{ Class string }

func (e *CheckError) Error() string { return "the CrowdSec LAPI check failed: " + e.Class }

// Settings are the bouncer settings (kv crowdsec.settings). The bouncer key, the machine password and the captcha
// secret are stored apart, sealed. Zero values of the P18 fields are their defaults (machine off, AppSec URL from the
// LAPI host, access log file off, no captcha provider, grace 240 minutes).
type Settings struct {
	Enabled     bool     `json:"enabled"`
	LAPIURL     string   `json:"lapi_url"`
	PollSeconds int      `json:"poll_seconds"`
	Origins     []string `json:"origins"`
	// MachineID with the machine password pushes every scanner auto block to the LAPI as an alert.
	MachineID string `json:"machine_id,omitempty"`
	// AppSecURL is the AppSec endpoint; "" = http://<LAPI host>:7422/.
	AppSecURL string `json:"appsec_url,omitempty"`
	// AccessLogFile writes <data>/logs/access.log for CrowdSec log acquisition (independent of Enabled).
	AccessLogFile bool `json:"access_log_file,omitempty"`
	// CaptchaProvider is "" (none: captcha decisions are skipped), turnstile or hcaptcha.
	CaptchaProvider string `json:"captcha_provider,omitempty"`
	CaptchaSiteID   string `json:"captcha_site_id,omitempty"`
	// CaptchaGraceMinutes: a solved captcha is not asked again for so long (0 = 240).
	CaptchaGraceMinutes int `json:"captcha_grace_minutes,omitempty"`
	// RemoveProtected (F6): with machine credentials npme deletes LAPI decisions of exact own addresses (ownBlocker).
	// Absent in stored settings = true.
	RemoveProtected bool `json:"remove_protected"`
}

// Captcha providers.
const (
	CaptchaNone      = "none"
	CaptchaTurnstile = "turnstile"
	CaptchaHCaptcha  = "hcaptcha"
)

// Grace returns the captcha grace time in minutes (the default for 0).
func (v Settings) Grace() int {
	if v.CaptchaGraceMinutes == 0 {
		return defaultGrace
	}
	return v.CaptchaGraceMinutes
}

// EffectiveAppSecURL returns AppSecURL, or http://<LAPI host>:7422/ ("" without a LAPI URL).
func (v Settings) EffectiveAppSecURL() string {
	if v.AppSecURL != "" {
		return v.AppSecURL
	}
	u, err := url.Parse(v.LAPIURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return "http://" + net.JoinHostPort(u.Hostname(), defaultAppSecPort) + "/"
}

// Secrets are the sealed values of SaveSettings: nil = keep, "" = remove, else replace.
type Secrets struct {
	Key, MachinePassword, CaptchaSecret *string
}

// secrets are the stored plain values ("" = none or unreadable).
type secrets struct {
	key, machinePassword, captchaSecret string
}

// DefaultSettings are the settings until an admin saves others: off, poll every 10 s, all origins, decisions of
// never-banned addresses removed (needs machine credentials).
func DefaultSettings() Settings {
	return Settings{PollSeconds: defaultPoll, Origins: []string{}, RemoveProtected: true}
}

// Status is the state of the bouncer.
type Status struct {
	State         string         `json:"state"` // off | starting | ok | failing
	LastSyncAt    int64          `json:"last_sync_at"`
	LastSuccessAt int64          `json:"last_success_at"`
	LastError     string         `json:"last_error"`
	Decisions     int            `json:"decisions"`
	Addresses     int            `json:"addresses"`
	Ranges        int            `json:"ranges"`  // ranges in the range file
	Captcha       int            `json:"captcha"` // addresses that get the captcha page
	Skipped       map[string]int `json:"skipped"` // reason → count of current decisions
	// Alerts is the state of the alert push: off, ok or failing; AlertError the class of the last failure.
	Alerts     string `json:"alerts"`
	AlertError string `json:"alert_error"`
	// ProtectedRemoved24h counts the decisions of never-banned addresses npme deleted at the LAPI in the last 24 hours;
	// ProtectedError is the class of the last failed delete ("" after a success or while the removal is off).
	ProtectedRemoved24h int    `json:"protected_removed_24h"`
	ProtectedError      string `json:"protected_error"`
}

// DecisionView is one current decision for the decisions list.
type DecisionView struct {
	ID         int64  `json:"id"`
	Type       string `json:"type"`
	Origin     string `json:"origin"`
	Scenario   string `json:"scenario"`
	Scope      string `json:"scope"`
	Value      string `json:"value"`
	Until      int64  `json:"until"`
	Applied    bool   `json:"applied"`
	SkipReason string `json:"skip_reason"`
}

// Blocker decides which addresses may be blocked (scanner.Service: never-block set, Ruling 25). A Blocker that also
// has BlockableNet(netip.Prefix) bool decides ranges of the range file; without it such ranges are protected.
type Blocker interface{ Blockable(netip.Addr) bool }

type netBlocker interface{ BlockableNet(netip.Prefix) bool }

// ownBlocker is a Blocker that tells the owner's and the fleet's own addresses (allow list, resolved hostname entries,
// automatic fleet addresses; never proxy profiles or private ranges). Only for those npme deletes LAPI decisions
// (remove_protected); without it nothing is deleted.
type ownBlocker interface{ OwnAddr(netip.Addr) bool }

// NetSink takes the ranges of the range file (blocknet.File). Kept returns the ranges of the last run.
type NetSink interface {
	Set(source string, prefixes []netip.Prefix)
	SetNow(source string, prefixes []netip.Prefix) // an admin's change (CrowdSec turned off): no reload gap
	Kept(source string) []netip.Prefix
}

// HistorySink stores the decision history and the CrowdSec counters (analytics.CSHistory). Both calls never block.
type HistorySink interface {
	Record(analytics.CSDelta)
	Count(kind, hostID string)
}

type Options struct {
	Store *store.Store
	Box   *secretbox.Box
	Dir   string // absolute: <RunDir>/blocks-cs
	// CaptchaDir is the absolute directory of the captcha marker files (<RunDir>/blocks-captcha); "" = captcha
	// decisions are skipped.
	CaptchaDir string
	// Nets takes the ban ranges too large to expand (blocknet); nil = such ranges are skipped as range_too_large.
	Nets NetSink
	// AccessLog is the access log file for CrowdSec (nil = the setting has no effect).
	AccessLog *AccessLog
	Blocker   Blocker // nil = only the built-in protection (loopback, unspecified, multicast)
	// History gets every applied stream answer, the decisions npme removed, CrowdSec turned off and the AppSec and
	// captcha outcomes; nil = none (analytics storage off).
	History HistorySink
	Events  events.Publisher
	// Audit records the decisions npme deleted because their address is never banned (nil = not audited).
	Audit   *audit.Logger
	Metrics *metrics.Metrics
	HTTP    *http.Client // nil = NewHTTPClient()
	Version string
	Now     func() time.Time
	Log     *slog.Logger
}

// Service syncs CrowdSec decisions into marker files.
type Service struct {
	o    Options
	m    *metrics.Metrics
	ev   events.Publisher
	now  func() time.Time
	log  *slog.Logger
	wake chan struct{}

	// saveMu serializes the saves (Save, SaveCaptcha): each reads the stored settings and writes them back
	saveMu sync.Mutex

	mu          sync.Mutex
	loaded      bool
	set         Settings
	key         string
	sec         secrets                  // machine password and captcha secret (key above)
	grace       map[netip.Addr]time.Time // solved captchas: no captcha until then
	gen         uint64                   // bumped by every saved settings change
	force       bool                     // SyncNow: a full sync now, also after a rejected key
	tab         *table
	synced      bool      // the table holds the answer of a successful full sync
	lastFull    time.Time // last successful full sync
	needFull    bool
	cancelSync  context.CancelFunc // ends the running LAPI request (SaveSettings)
	keyRejected bool
	failures    int
	failSince   time.Time
	published   bool        // crowdsec.lapi_unreachable is open
	syncReqs    []time.Time // SyncNow calls of the last minute
	st          Status
	scopes      map[string]int

	// owned by the Run goroutine (step)
	files    map[netip.Addr]struct{} // addresses with marker files
	dirDirty bool                    // the next file work syncs the whole directory
	cleared  bool                    // the directory was emptied for the disabled state
	histOff  bool                    // the history got Off since the last recorded answer

	// fileMu serializes the captcha files between Run and Solved
	fileMu   sync.Mutex
	capFiles map[netip.Addr]struct{} // addresses with captcha marker files (nil = sync the whole directory)

	alerts alertState
	prot   protectedState // removal of decisions of never-banned addresses (remove.go)

	removed map[int64]struct{} // under mu: decisions deleted from npme, hidden from List, dropped from tab by the next step

	lastErrLog atomic.Int64
}

// New creates the service; Load reads the settings.
func New(o Options) *Service {
	if o.Events == nil {
		o.Events = events.Nop{}
	}
	if o.Metrics == nil {
		o.Metrics = metrics.New()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.HTTP == nil {
		o.HTTP = NewHTTPClient()
	}
	return &Service{o: o, m: o.Metrics, ev: o.Events, now: o.Now, log: o.Log, wake: make(chan struct{}, 1),
		set: DefaultSettings(), tab: newTable(), needFull: true, st: Status{State: "off", Skipped: map[string]int{}, Alerts: "off"},
		scopes: map[string]int{}, grace: map[netip.Addr]time.Time{}, alerts: newAlertState(), prot: newProtectedState()}
}

// Load reads the settings and the key and prepares the block directory before nginx starts: with CrowdSec off it
// is emptied; with CrowdSec on the existing files stay until the first successful full sync (fail closed).
func (s *Service) Load(ctx context.Context) error {
	if !filepath.IsAbs(s.o.Dir) {
		return errors.New("crowdsec: the block directory must be an absolute path")
	}
	set, sec, _, err := s.read(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.set, s.key, s.sec, s.loaded = set, sec.key, sec, true
	if set.Enabled {
		s.st.State = "starting"
	}
	s.mu.Unlock()
	s.applyAccessLog(set)
	if err := ensureDir(s.o.Dir); err != nil {
		return err
	}
	if s.o.CaptchaDir != "" {
		if err := ensureDir(s.o.CaptchaDir); err != nil {
			return err
		}
	}
	if !set.Enabled {
		if err := syncDir(s.o.Dir, nil); err != nil {
			return err
		}
		if err := s.clearCaptcha(); err != nil {
			return err
		}
		if s.o.Nets != nil {
			s.o.Nets.Set(blocknet.SourceCrowdSec, nil)
		}
		s.files, s.cleared = nil, true
		return nil
	}
	s.pruneKept()
	return nil
}

// applyAccessLog turns the access log file on or off.
func (s *Service) applyAccessLog(set Settings) {
	if s.o.AccessLog != nil {
		s.o.AccessLog.SetEnabled(set.AccessLogFile)
	}
}

// clearCaptcha removes every captcha marker file.
func (s *Service) clearCaptcha() error {
	if s.o.CaptchaDir == "" {
		return nil
	}
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	err := syncDir(s.o.CaptchaDir, nil)
	s.capFiles = map[netip.Addr]struct{}{}
	if err != nil {
		s.capFiles = nil
	}
	return err
}

// pruneKept runs while the files of the last run are kept (before the first successful full sync): it removes the
// marker files of addresses that may no longer be blocked (the never-block set can have grown since) and counts
// the rest for the status. Runs in Load and in the Run goroutine only.
func (s *Service) pruneKept() {
	ents, err := os.ReadDir(s.o.Dir)
	if err != nil {
		s.logError("crowdsec: reading the block directory failed", err)
		return
	}
	kept := map[netip.Addr]struct{}{}
	var errs []error
	for _, e := range ents {
		a, err := netip.ParseAddr(e.Name())
		if err != nil {
			continue
		}
		a = a.WithZone("").Unmap()
		if builtinProtected(a) || !s.blockable(a) {
			errs = append(errs, remove(filepath.Join(s.o.Dir, e.Name())))
			continue
		}
		kept[a] = struct{}{}
	}
	if err := errors.Join(errs...); err != nil {
		s.logError("crowdsec: removing block files of never-blocked addresses failed", err)
	}
	ranges := 0
	if s.o.Nets != nil {
		var keep []netip.Prefix
		for _, p := range s.o.Nets.Kept(blocknet.SourceCrowdSec) {
			if !builtinProtectedNet(p) && s.blockableNet(p) {
				keep = append(keep, p)
			}
		}
		s.o.Nets.Set(blocknet.SourceCrowdSec, keep)
		ranges = len(keep)
	}
	capN := s.pruneKeptCaptcha()
	s.mu.Lock()
	s.st.Addresses, s.st.Ranges, s.st.Captcha = len(kept), ranges, capN
	s.mu.Unlock()
}

// pruneKeptCaptcha removes kept captcha files of protected addresses, of addresses in grace and all of them while no
// captcha provider is set; it returns the number kept.
func (s *Service) pruneKeptCaptcha() int {
	if s.o.CaptchaDir == "" {
		return 0
	}
	s.mu.Lock()
	on := s.captchaOnLocked()
	s.mu.Unlock()
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	ents, err := os.ReadDir(s.o.CaptchaDir)
	if err != nil {
		s.logError("crowdsec: reading the captcha directory failed", err)
		return 0
	}
	n := 0
	for _, e := range ents {
		a, err := netip.ParseAddr(e.Name())
		if err != nil {
			continue
		}
		a = a.WithZone("").Unmap()
		if !on || builtinProtected(a) || !s.blockable(a) || s.inGrace(a) {
			_ = remove(filepath.Join(s.o.CaptchaDir, e.Name()))
			continue
		}
		if !a.Is4In6() && e.Name() == a.String() {
			n++
		}
	}
	s.capFiles = nil // the next write syncs the whole directory
	return n
}

// inGrace reports whether a solved its captcha within the grace time.
func (s *Service) inGrace(a netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.grace[a]
	return ok && s.now().Before(until)
}

// captchaOnLocked reports whether captcha decisions apply: a directory, a provider, its site key and its secret.
// The caller holds s.mu.
func (s *Service) captchaOnLocked() bool {
	return s.o.CaptchaDir != "" && s.set.CaptchaProvider != "" && s.set.CaptchaProvider != CaptchaNone &&
		s.set.CaptchaSiteID != "" && s.sec.captchaSecret != ""
}

// read returns the stored settings, the plain secrets ("" when none or unreadable) and whether the stored settings
// are invalid (then the defaults, CrowdSec off, are returned).
func (s *Service) read(ctx context.Context) (Settings, secrets, bool, error) {
	set := DefaultSettings()
	raw, ok, err := s.o.Store.KVGet(ctx, settingsKey)
	if err != nil {
		return Settings{}, secrets{}, false, fmt.Errorf("crowdsec: read settings: %w", err)
	}
	invalidStored := false
	if ok {
		v := Settings{RemoveProtected: true} // absent in settings stored before F6 = on
		if json.Unmarshal([]byte(raw), &v) != nil {
			invalidStored = true
		} else if n, err := v.normalize(); err != nil {
			invalidStored = true
		} else {
			set = n
		}
		if invalidStored {
			s.log.Error("crowdsec: the stored settings are invalid; CrowdSec is off until its settings are saved again")
		}
	}
	var sec secrets
	for _, x := range []struct {
		kv, aad, what string
		dst           *string
	}{
		{keyKey, keyAAD, "bouncer key", &sec.key},
		{machineKey, machineAAD, "machine password", &sec.machinePassword},
		{captchaKey, captchaAAD, "captcha secret", &sec.captchaSecret},
	} {
		sealed, ok, err := s.o.Store.KVGet(ctx, x.kv)
		if err != nil {
			return Settings{}, secrets{}, false, fmt.Errorf("crowdsec: read %s: %w", x.what, err)
		}
		if ok && sealed != "" {
			b, err := s.o.Box.Open(sealed, x.aad)
			if err != nil {
				s.log.Error("crowdsec: the stored " + x.what + " cannot be opened; save it again in the CrowdSec settings")
			} else {
				*x.dst = string(b)
			}
		}
	}
	return set, sec, invalidStored, nil
}

func invalid(field, reason string) error { return &hosts.ValidationError{Field: field, Reason: reason} }

// normalize validates v (Ruling 26) and returns the settings to store. Errors are *hosts.ValidationError.
func (v Settings) normalize() (Settings, error) {
	out := Settings{Enabled: v.Enabled, LAPIURL: strings.TrimSpace(v.LAPIURL), PollSeconds: v.PollSeconds, Origins: []string{},
		RemoveProtected: v.RemoveProtected}
	if out.PollSeconds == 0 {
		out.PollSeconds = defaultPoll
	}
	if out.PollSeconds < minPoll || out.PollSeconds > maxPoll {
		return Settings{}, invalid("poll_seconds", "must be between 10 and 300")
	}
	if out.LAPIURL == "" {
		if out.Enabled {
			return Settings{}, invalid("lapi_url", "is required when CrowdSec is enabled")
		}
	} else {
		u, err := url.Parse(out.LAPIURL)
		switch {
		case len(out.LAPIURL) > maxURLLen || strings.ContainsFunc(out.LAPIURL, func(r rune) bool { return r < 0x21 || r == 0x7f }):
			return Settings{}, invalid("lapi_url", "must be at most 512 characters without spaces or control characters")
		case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Opaque != "":
			return Settings{}, invalid("lapi_url", "must be an http or https URL such as http://crowdsec:8080")
		case u.User != nil:
			return Settings{}, invalid("lapi_url", "must not contain a user name or password")
		case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(out.LAPIURL, "?#"):
			return Settings{}, invalid("lapi_url", "must not have a query or fragment")
		}
		if p := u.Port(); p != "" {
			if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
				return Settings{}, invalid("lapi_url", "has an invalid port")
			}
		}
	}
	if err := checkURL("appsec_url", strings.TrimSpace(v.AppSecURL), "http://crowdsec:7422"); err != nil {
		return Settings{}, err
	}
	out.AppSecURL = strings.TrimSpace(v.AppSecURL)
	out.AccessLogFile = v.AccessLogFile
	out.MachineID = strings.TrimSpace(v.MachineID)
	if len(out.MachineID) > maxMachineLen || strings.ContainsFunc(out.MachineID, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return Settings{}, invalid("machine_id", "must be at most 255 printable characters without spaces")
	}
	switch p := strings.ToLower(strings.TrimSpace(v.CaptchaProvider)); p {
	case "", CaptchaNone:
	case CaptchaTurnstile, CaptchaHCaptcha:
		out.CaptchaProvider = p
	default:
		return Settings{}, invalid("captcha_provider", "must be none, turnstile or hcaptcha")
	}
	out.CaptchaSiteID = strings.TrimSpace(v.CaptchaSiteID)
	if len(out.CaptchaSiteID) > maxSiteKeyLen || strings.ContainsFunc(out.CaptchaSiteID, func(r rune) bool {
		return r < 0x21 || r > 0x7e || r == '"' || r == '<' || r == '>' || r == '&' || r == '\''
	}) {
		return Settings{}, invalid("captcha_site_id", "must be at most 255 printable characters without spaces, quotes or <>&")
	}
	if out.CaptchaProvider != "" && out.CaptchaSiteID == "" {
		return Settings{}, invalid("captcha_site_id", "is required with a captcha provider")
	}
	if g := v.CaptchaGraceMinutes; g != 0 && (g < minGrace || g > maxGrace) {
		return Settings{}, invalid("captcha_grace_minutes", "must be between 5 and 10080")
	}
	out.CaptchaGraceMinutes = v.CaptchaGraceMinutes
	if out.CaptchaGraceMinutes == defaultGrace {
		out.CaptchaGraceMinutes = 0
	}
	for i, o := range v.Origins {
		k := slices.IndexFunc(Origins, func(x string) bool { return strings.EqualFold(x, strings.TrimSpace(o)) })
		if k < 0 {
			return Settings{}, invalid(fmt.Sprintf("origins[%d]", i), "must be one of crowdsec, cscli, CAPI, lists, console")
		}
		if !slices.Contains(out.Origins, Origins[k]) {
			out.Origins = append(out.Origins, Origins[k])
		}
	}
	return out, nil
}

// checkURL validates an optional http or https URL without user, query or fragment.
func checkURL(field, v, example string) error {
	if v == "" {
		return nil
	}
	u, err := url.Parse(v)
	switch {
	case len(v) > maxURLLen || strings.ContainsFunc(v, func(r rune) bool { return r < 0x21 || r == 0x7f }):
		return invalid(field, "must be at most 512 characters without spaces or control characters")
	case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Opaque != "":
		return invalid(field, "must be an http or https URL such as "+example)
	case u.User != nil:
		return invalid(field, "must not contain a user name or password")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(v, "?#"):
		return invalid(field, "must not have a query or fragment")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return invalid(field, "has an invalid port")
		}
	}
	return nil
}

// validKey reports whether k is 1–512 printable ASCII characters without spaces.
func validKey(k string) bool {
	if k == "" || len(k) > maxKeyLen {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] < 0x21 || k[i] > 0x7e {
			return false
		}
	}
	return true
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// InsecureTransport reports whether u is an http URL whose host is not loopback, private or a single-label name
// (the UI warns: the bouncer key then crosses the network in plain text).
func InsecureTransport(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "http" {
		return false
	}
	h := p.Hostname()
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		return !(a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a))
	}
	return strings.Contains(h, ".") && !strings.HasSuffix(h, ".local") && !strings.HasSuffix(h, ".internal") &&
		!strings.HasSuffix(h, ".lan") && !strings.HasSuffix(h, ".home.arpa")
}

// Settings returns the stored settings and whether a bouncer key is stored.
func (s *Service) Settings(ctx context.Context) (Settings, bool, error) {
	set, keySet, _, err := s.SettingsState(ctx)
	return set, keySet, err
}

// SettingsState is Settings plus storedInvalid: the stored settings could not be read, CrowdSec is off until valid
// settings are saved.
func (s *Service) SettingsState(ctx context.Context) (set Settings, keySet, storedInvalid bool, err error) {
	set, sec, storedInvalid, err := s.read(ctx)
	return set, sec.key != "", storedInvalid, err
}

// SecretsSet reports which secrets are stored (never their values).
type SecretsSet struct{ Key, MachinePassword, CaptchaSecret bool }

// StoredSecrets reports which secrets are stored.
func (s *Service) StoredSecrets(ctx context.Context) (SecretsSet, error) {
	_, sec, _, err := s.read(ctx)
	return SecretsSet{Key: sec.key != "", MachinePassword: sec.machinePassword != "", CaptchaSecret: sec.captchaSecret != ""}, err
}

// CaptchaCredentials returns the stored captcha provider ("" = none), site key and plain secret ("" = none or
// unreadable). Only for the fleet copy of the secret to another instance (copy-captcha-secret): the secret must
// never reach an answer, a log or the audit log.
func (s *Service) CaptchaCredentials(ctx context.Context) (provider, siteID, secret string, err error) {
	set, sec, _, err := s.read(ctx)
	if err != nil {
		return "", "", "", err
	}
	return set.CaptchaProvider, set.CaptchaSiteID, sec.captchaSecret, nil
}

// SaveSettings validates v (Ruling 26) and the key (nil = keep, "" = clear, else replace), checks the LAPI with
// GET /v1/decisions when the result is enabled and check is set (a failure is a *CheckError), and stores both
// unless dryRun. It returns the settings before and after (never the key) and whether the key changed. A stored
// change makes the next sync a full one and ends a rejected-key pause.
func (s *Service) SaveSettings(ctx context.Context, v Settings, key *string, check, dryRun bool) (before, after Settings, keyChanged bool, err error) {
	before, after, changed, err := s.Save(ctx, v, Secrets{Key: key}, check, dryRun)
	return before, after, changed.Key, err
}

// Save is SaveSettings with every secret (nil = keep, "" = remove, else replace). With enabled, check and machine
// credentials it also logs in at /v1/watchers/login. changed reports which secrets changed.
func (s *Service) Save(ctx context.Context, v Settings, in Secrets, check, dryRun bool) (before, after Settings, changed SecretsSet, err error) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	return s.save(ctx, v, in, check, dryRun)
}

// SaveCaptcha changes only the captcha provider ("" or none = off), the site key and the secret (nil = keep, "" =
// remove) and keeps every other stored setting; it runs under the same lock as Save, so a concurrent save is never
// undone. The Local API is not checked (nothing it uses changes). ErrStoredInvalid when the stored settings cannot be
// read. Results like Save.
func (s *Service) SaveCaptcha(ctx context.Context, provider, siteID string, secret *string, dryRun bool) (before, after Settings, changed SecretsSet, err error) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	cur, _, invalidStored, err := s.read(ctx)
	if err != nil {
		return Settings{}, Settings{}, SecretsSet{}, err
	}
	if invalidStored {
		return Settings{}, Settings{}, SecretsSet{}, ErrStoredInvalid
	}
	cur.CaptchaProvider, cur.CaptchaSiteID = provider, siteID
	return s.save(ctx, cur, Secrets{CaptchaSecret: secret}, false, dryRun)
}

func (s *Service) save(ctx context.Context, v Settings, in Secrets, check, dryRun bool) (before, after Settings, changed SecretsSet, err error) {
	after, err = v.normalize()
	if err != nil {
		return Settings{}, Settings{}, SecretsSet{}, err
	}
	if in.Key != nil && *in.Key != "" && !validKey(strings.TrimSpace(*in.Key)) {
		return Settings{}, Settings{}, SecretsSet{}, invalid("key", "must be 1 to 512 printable characters without spaces")
	}
	if in.MachinePassword != nil && *in.MachinePassword != "" && !validKey(strings.TrimSpace(*in.MachinePassword)) {
		return Settings{}, Settings{}, SecretsSet{}, invalid("machine_password", "must be 1 to 512 printable characters without spaces")
	}
	if in.CaptchaSecret != nil && *in.CaptchaSecret != "" && !validKey(strings.TrimSpace(*in.CaptchaSecret)) {
		return Settings{}, Settings{}, SecretsSet{}, invalid("captcha_secret", "must be 1 to 512 printable characters without spaces")
	}
	before, old, _, err := s.read(ctx)
	if err != nil {
		return Settings{}, Settings{}, SecretsSet{}, err
	}
	next := old
	pick := func(dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
		}
	}
	pick(&next.key, in.Key)
	pick(&next.machinePassword, in.MachinePassword)
	pick(&next.captchaSecret, in.CaptchaSecret)
	changed = SecretsSet{Key: next.key != old.key, MachinePassword: next.machinePassword != old.machinePassword,
		CaptchaSecret: next.captchaSecret != old.captchaSecret}
	if after.Enabled && next.key == "" {
		return Settings{}, Settings{}, SecretsSet{}, invalid("key", "is required when CrowdSec is enabled (cscli bouncers add npme)")
	}
	if after.MachineID != "" && next.machinePassword == "" {
		return Settings{}, Settings{}, SecretsSet{}, invalid("machine_password", "is required with a machine_id (cscli machines add npme --password …)")
	}
	if after.CaptchaProvider != "" && next.captchaSecret == "" {
		return Settings{}, Settings{}, SecretsSet{}, invalid("captcha_secret", "is required with a captcha provider")
	}
	if after.Enabled && check {
		cctx, cancel := context.WithTimeout(ctx, checkTimeout)
		err := (&Client{BaseURL: after.LAPIURL, Key: next.key, Version: s.o.Version, Origins: after.Origins, HTTP: s.o.HTTP}).Check(cctx)
		if err == nil && after.MachineID != "" {
			_, _, err = (&Client{BaseURL: after.LAPIURL, Version: s.o.Version, HTTP: s.o.HTTP}).Login(cctx, after.MachineID, next.machinePassword)
			if errors.Is(err, ErrKeyRejected) {
				err = ErrMachineRejected
			}
		}
		cancel()
		if err != nil {
			return Settings{}, Settings{}, SecretsSet{}, &CheckError{Class: ErrorClass(err)}
		}
	}
	if dryRun {
		return before, after, changed, nil
	}
	raw, err := json.Marshal(after)
	if err != nil {
		return Settings{}, Settings{}, SecretsSet{}, err
	}
	writes := map[string]string{} // kv key → sealed value ("" = delete)
	for _, x := range []struct {
		changed bool
		kv, aad string
		plain   string
	}{
		{changed.Key, keyKey, keyAAD, next.key},
		{changed.MachinePassword, machineKey, machineAAD, next.machinePassword},
		{changed.CaptchaSecret, captchaKey, captchaAAD, next.captchaSecret},
	} {
		if !x.changed {
			continue
		}
		sealed := ""
		if x.plain != "" {
			if sealed, err = s.o.Box.Seal([]byte(x.plain), x.aad); err != nil {
				return Settings{}, Settings{}, SecretsSet{}, err
			}
		}
		writes[x.kv] = sealed
	}
	if err := s.store(ctx, string(raw), writes); err != nil {
		return Settings{}, Settings{}, SecretsSet{}, err
	}
	s.mu.Lock()
	s.set, s.key, s.sec, s.loaded = after, next.key, next, true
	s.gen++
	if s.cancelSync != nil { // a request with the old settings would hold the change up to 60 s
		s.cancelSync()
	}
	s.needFull, s.keyRejected, s.failures = true, false, 0
	if after.Enabled && s.st.State == "off" {
		s.st.State = "starting"
	}
	// A new key or Local API: the old outage (and its open event, maybe "key rejected") is about the old settings.
	resolve := false
	if changed.Key || before.LAPIURL != after.LAPIURL {
		resolve = s.published
		s.failSince, s.published = time.Time{}, false
	}
	s.mu.Unlock()
	if changed.MachinePassword || before.MachineID != after.MachineID || before.LAPIURL != after.LAPIURL {
		s.alerts.reset()
	}
	s.applyAccessLog(after)
	if resolve {
		s.ev.Resolve(events.CrowdSecLAPIUnreachable, "lapi")
	}
	s.signal()
	return before, after, changed, nil
}

func (s *Service) store(ctx context.Context, raw string, writes map[string]string) error {
	st := s.o.Store
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := st.KVSetTx(ctx, tx, settingsKey, raw); err != nil {
		return err
	}
	for k, sealed := range writes {
		if err := setOrDelete(ctx, st, tx, k, sealed); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func setOrDelete(ctx context.Context, st *store.Store, tx *sql.Tx, key, sealed string) error {
	if sealed == "" {
		_, err := tx.ExecContext(ctx, st.Rebind("DELETE FROM kv WHERE key = ?"), key)
		return err
	}
	return st.KVSetTx(ctx, tx, key, sealed)
}

// Nudge asks Run for a step now, without waiting: the scanner's never-block set changed, so the files of
// addresses that became protected go away at once instead of at the next poll.
func (s *Service) Nudge() { s.signal() }

func (s *Service) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Status returns the state of the bouncer.
func (s *Service) Status() Status {
	s.mu.Lock()
	st := s.st
	st.Skipped = make(map[string]int, len(s.st.Skipped))
	for k, v := range s.st.Skipped {
		st.Skipped[k] = v
	}
	machine := s.set.Enabled && s.set.MachineID != ""
	removeOn := s.machineOnLocked() && s.set.RemoveProtected
	s.mu.Unlock()
	st.Alerts, st.AlertError = "off", ""
	if machine {
		st.Alerts, st.AlertError = s.alerts.status()
	}
	st.ProtectedRemoved24h, st.ProtectedError = s.prot.status(s.now(), removeOn)
	return st
}

// MetricsState is the input of the CrowdSec gauges.
func (s *Service) MetricsState() metrics.CrowdSecState {
	s.mu.Lock()
	defer s.mu.Unlock()
	scopes := make(map[string]int, len(s.scopes))
	for k, v := range s.scopes {
		scopes[k] = v
	}
	return metrics.CrowdSecState{Decisions: scopes, Addresses: s.st.Addresses, LastSuccess: float64(s.st.LastSuccessAt) / 1000}
}

// DecisionFilter filters List: IP "" = all, else the decisions that cover IP; Scope "" = all, else ip, range or other
// (any other scope); Type "" = all, else ban, captcha or other; Before > 0 = only IDs below it (paging); Limit ≥ 1.
type DecisionFilter struct {
	IP, Scope, Type string
	Before          int64
	Limit           int
}

// Decisions lists the current decisions, newest (highest ID) first; ip "" = all, else the decisions that cover ip.
// truncated reports that more than limit decisions match. With ip, a range decision that blocks other addresses but
// never ip (a protected address) is shown as not applied with reason protected.
func (s *Service) Decisions(ip string, limit int) (list []DecisionView, truncated bool) {
	return s.List(DecisionFilter{IP: ip, Limit: limit})
}

// List lists the current decisions that match f, newest (highest ID) first; truncated reports that more match (the
// next page starts below the ID of the last one).
func (s *Service) List(f DecisionFilter) (list []DecisionView, truncated bool) {
	var addr netip.Addr
	if f.IP != "" {
		a, err := netip.ParseAddr(f.IP)
		if err != nil {
			return []DecisionView{}, false
		}
		addr = a.WithZone("").Unmap()
	}
	if f.Limit < 1 {
		f.Limit = 1
	}
	match := func(id int64, x *decision) bool {
		if f.Before > 0 && id >= f.Before {
			return false
		}
		if _, gone := s.removed[id]; gone {
			return false
		}
		if f.IP != "" && !((x.prefix.IsValid() && x.prefix.Contains(addr)) || (!x.prefix.IsValid() && x.d.Value == f.IP)) {
			return false
		}
		if f.Scope != "" && scopeClass(x.d.Scope) != f.Scope {
			return false
		}
		if f.Type != "" && typeClass(x.d.Type) != f.Type {
			return false
		}
		return true
	}
	s.mu.Lock()
	ids := make([]int64, 0, len(s.tab.byID))
	for id, x := range s.tab.byID {
		if match(id, x) {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b int64) int { return cmp.Compare(b, a) })
	if len(ids) > f.Limit {
		ids, truncated = ids[:f.Limit], true
	}
	list = make([]DecisionView, 0, len(ids))
	for _, id := range ids {
		x := s.tab.byID[id]
		skip := x.skip
		if skip == "" && addr.IsValid() && (builtinProtected(addr) || !s.blockable(addr)) {
			skip = SkipProtected
		}
		list = append(list, DecisionView{ID: id, Type: x.d.Type, Origin: x.d.Origin, Scenario: x.d.Scenario, Scope: x.d.Scope, Value: x.d.Value,
			Until: x.until.UnixMilli(), Applied: skip == "", SkipReason: skip})
	}
	s.mu.Unlock()
	return list, truncated
}

func scopeClass(scope string) string {
	if sc := strings.ToLower(scope); sc == "ip" || sc == "range" {
		return sc
	}
	return "other"
}

func typeClass(t string) string {
	if v := strings.ToLower(t); v == TypeBan || v == TypeCaptcha {
		return v
	}
	return "other"
}

// Enabled reports whether CrowdSec is on.
func (s *Service) Enabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set.Enabled
}

// SyncNow asks Run for a full sync now (also after a rejected key). ErrDisabled while CrowdSec is off,
// ErrRateLimited above 6 calls per minute.
func (s *Service) SyncNow() error {
	s.mu.Lock()
	if !s.set.Enabled {
		s.mu.Unlock()
		return ErrDisabled
	}
	now := s.now()
	s.syncReqs = slices.DeleteFunc(s.syncReqs, func(t time.Time) bool { return now.Sub(t) >= syncNowWindow })
	if len(s.syncReqs) >= syncNowLimit {
		s.mu.Unlock()
		return ErrRateLimited
	}
	s.syncReqs = append(s.syncReqs, now)
	s.force = true
	s.mu.Unlock()
	s.signal()
	return nil
}

// Run syncs until ctx ends: every poll_seconds, after a failure at min(poll × 2^n, 5 min), after a rejected key only
// on a settings change or SyncNow.
func (s *Service) Run(ctx context.Context) {
	for {
		wait := s.step(ctx)
		if ctx.Err() != nil {
			return
		}
		if wait <= 0 {
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-s.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// step runs one sync and returns the time until the next one.
func (s *Service) step(ctx context.Context) time.Duration {
	s.mu.Lock()
	if !s.loaded {
		s.mu.Unlock()
		set, sec, _, err := s.read(ctx)
		if err != nil {
			s.logError("crowdsec: reading the settings failed", err)
			return idleWait
		}
		s.mu.Lock()
		if !s.loaded {
			s.set, s.key, s.sec, s.loaded = set, sec.key, sec, true
		}
	}
	set, key, gen, force := s.set, s.key, s.gen, s.force
	s.force = false
	if !set.Enabled {
		resolve := s.published
		s.tab, s.synced, s.lastFull, s.needFull, s.keyRejected, s.failures, s.failSince, s.published = newTable(), false, time.Time{}, true, false, 0, time.Time{}, false
		s.removed = nil
		s.st = Status{State: "off", Skipped: map[string]int{}, Alerts: "off"}
		s.scopes = map[string]int{}
		s.grace = map[netip.Addr]time.Time{}
		s.mu.Unlock()
		if resolve {
			s.ev.Resolve(events.CrowdSecLAPIUnreachable, "lapi")
		}
		if !s.histOff && s.o.History != nil {
			s.o.History.Record(analytics.CSDelta{At: s.now(), Off: true}) // every open episode ends as stopped
			s.histOff = true
		}
		if !s.cleared {
			if err := syncDir(s.o.Dir, nil); err != nil {
				s.logError("crowdsec: emptying the block directory failed", err)
				return idleWait
			}
			if err := s.clearCaptcha(); err != nil {
				s.logError("crowdsec: emptying the captcha directory failed", err)
				return idleWait
			}
			if s.o.Nets != nil {
				s.o.Nets.SetNow(blocknet.SourceCrowdSec, nil)
			}
			s.files, s.cleared, s.dirDirty = nil, true, false
		}
		return time.Hour // a settings change wakes Run
	}
	s.cleared = false
	poll := time.Duration(set.PollSeconds) * time.Second
	ask := !s.keyRejected || force
	full := s.needFull || force || !s.synced || s.now().Sub(s.lastFull) >= fullResync
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.cancelSync = cancel
	s.mu.Unlock()

	var (
		stream Stream
		err    error
	)
	switch {
	case ask && key == "":
		err = errKeyUnreadable // only an unreadable stored key gets here: no request without a key
	case ask:
		c := &Client{BaseURL: set.LAPIURL, Key: key, Version: s.o.Version, Origins: set.Origins, HTTP: s.o.HTTP}
		stream, err = c.Stream(sctx, full)
		if ctx.Err() != nil {
			return 0
		}
	}
	now := s.now()
	// A full answer becomes a new table before the lock is taken: the Run goroutine is the only writer of s.tab,
	// so reading it here is safe, and Status, Decisions and the metrics scrape do not wait for the work.
	var next *table
	if ask && err == nil && full {
		next = s.tab.replaced(stream.New, now)
	}

	s.mu.Lock()
	s.cancelSync = nil
	if s.gen != gen { // the settings changed during the request: start over with the new ones
		s.mu.Unlock()
		return 0
	}
	var (
		event   *events.Event
		resolve bool
		wait    = poll
	)
	switch {
	case !ask: // key rejected: no request until the settings change, local expiry only
		wait = idleWait
	case err != nil:
		class := ErrorClass(err)
		rejected := errors.Is(err, ErrKeyRejected)
		keyErr := rejected || errors.Is(err, errKeyUnreadable) // no request until the key changes
		if s.st.State != "failing" || s.st.LastError != class {
			s.log.Warn("crowdsec: the decision sync failed; the current blocks stay", "error", class)
		}
		s.needFull = true
		s.failures++
		if s.failSince.IsZero() {
			s.failSince = now
		}
		s.st.LastSyncAt, s.st.State, s.st.LastError = now.UnixMilli(), "failing", class
		s.keyRejected = keyErr
		if keyErr {
			wait = idleWait
		} else {
			wait = backoff(poll, s.failures)
		}
		if !s.published && (keyErr || now.Sub(s.failSince) >= eventAfter) {
			s.published = true
			event = s.unreachableEvent(set.LAPIURL, class, rejected, now)
		}
		s.m.CrowdSecSync("failed")
	default:
		if full {
			s.tab, s.lastFull = next, now
		} else {
			s.tab.delta(stream, now)
		}
		if s.st.State == "failing" {
			s.log.Info("crowdsec: the decision sync works again")
		}
		resolve = s.published
		s.synced, s.needFull, s.keyRejected, s.failures, s.failSince, s.published = true, false, false, 0, time.Time{}, false
		s.st.LastSyncAt, s.st.LastSuccessAt, s.st.State, s.st.LastError = now.UnixMilli(), now.UnixMilli(), "ok", ""
		s.m.CrowdSecSync("ok")
	}
	// decisions deleted from npme (DeleteDecision, Unblocked) leave the table now, also when the answer of this step
	// was read before the delete; the Run goroutine is the only writer of the table
	for id := range s.removed {
		delete(s.tab.byID, id)
	}
	s.removed = nil
	apply := s.synced // before the first successful full sync the files of the last run stay (fail closed)
	fullFiles := full && ask && err == nil
	tab := s.tab
	captchaOn := s.captchaOnLocked()
	removeOn := s.machineOnLocked() && s.set.RemoveProtected
	for a, until := range s.grace {
		if !now.Before(until) {
			delete(s.grace, a)
		}
	}
	s.mu.Unlock()

	var p plan
	if apply {
		// outside the lock, see above
		p = tab.plan(now, planOptions{blockable: s.blockable, blockableNet: s.blockableNet, captcha: captchaOn})
		s.mu.Lock()
		tab.commit(p)
		s.st.Decisions, s.st.Skipped, s.scopes = p.decisions, p.skipped, p.scopes
		s.mu.Unlock()
	}

	if event != nil {
		s.ev.Publish(*event)
	}
	if resolve {
		s.ev.Resolve(events.CrowdSecLAPIUnreachable, "lapi")
	}
	for reason, n := range p.newlySkipped {
		s.m.CrowdSecSkipped(reason, n)
	}
	if apply {
		s.writeFiles(p.want, fullFiles)
		capN := s.writeCaptcha(p.captcha, fullFiles)
		ranges := 0
		if s.o.Nets != nil {
			s.o.Nets.Set(blocknet.SourceCrowdSec, p.nets)
			ranges = len(p.nets)
		}
		s.mu.Lock()
		s.st.Addresses, s.st.Ranges, s.st.Captcha = len(s.files), ranges, capN
		s.mu.Unlock()
		if ask && err == nil {
			s.recordStep(set, stream, fullFiles, tab, now)
		}
		if removeOn {
			// decisions of exact never-banned addresses: deleted at the LAPI by the RunProtected worker (throttled per
			// address); every step queues them, so a new never-ban entry (allow list, resolved hostname) and a failed
			// delete are handled here too
			s.queueProtected(p.protected, now)
		}
	} else {
		s.pruneKept()
	}
	return wait
}

// recordStep hands a successful stream answer to the history after it was applied: a full answer with every current
// decision, a delta with its new decisions (as the table holds them now: applied or the skip reason) and the IDs it
// deleted. Runs on the Run goroutine (the only writer of the table).
func (s *Service) recordStep(set Settings, st Stream, full bool, tab *table, now time.Time) {
	if s.o.History == nil {
		return
	}
	s.histOff = false
	key, lapi := analytics.CSLAPIKey(set.LAPIURL, set.Origins)
	d := analytics.CSDelta{LAPIKey: key, LAPI: lapi, At: now, Full: full}
	add := func(id int64, x *decision) {
		d.New = append(d.New, analytics.CSDecision{ID: id, Origin: x.d.Origin, Scenario: x.d.Scenario, Scope: x.d.Scope, Type: x.d.Type,
			Value: x.d.Value, Until: x.until, Applied: x.skip == "", SkipReason: x.skip})
	}
	if full {
		d.New = make([]analytics.CSDecision, 0, len(tab.byID))
		for id, x := range tab.byID {
			add(id, x)
		}
	} else {
		for _, x := range st.Deleted {
			d.Ended = append(d.Ended, analytics.CSEnded{ID: x.ID, Reason: analytics.CSEndDeleted})
		}
		for _, x := range st.New {
			if y := tab.byID[x.ID]; y != nil {
				add(x.ID, y)
			}
		}
		if len(d.New) == 0 && len(d.Ended) == 0 {
			return
		}
	}
	s.o.History.Record(d)
}

// recordRemoved tells the history that npme deleted these decisions at the LAPI.
func (s *Service) recordRemoved(ids []int64) {
	if s.o.History == nil || len(ids) == 0 {
		return
	}
	s.mu.Lock()
	key, lapi := analytics.CSLAPIKey(s.set.LAPIURL, s.set.Origins)
	s.mu.Unlock()
	d := analytics.CSDelta{LAPIKey: key, LAPI: lapi, At: s.now()}
	for _, id := range ids {
		d.Ended = append(d.Ended, analytics.CSEnded{ID: id, Reason: analytics.CSEndRemoved})
	}
	s.o.History.Record(d)
}

// count counts an AppSec or captcha outcome (analytics.CSAppSecBlock, CSCaptchaSolved, CSCaptchaFailed).
func (s *Service) count(kind string) {
	if s.o.History != nil {
		s.o.History.Count(kind, "") // the AppSec and captcha sockets do not know the host
	}
}

func (s *Service) blockable(a netip.Addr) bool {
	return s.o.Blocker == nil || s.o.Blocker.Blockable(a)
}

// ownAddr reports whether a is an own address whose LAPI decisions npme deletes (see ownBlocker).
func (s *Service) ownAddr(a netip.Addr) bool {
	ob, ok := s.o.Blocker.(ownBlocker)
	return ok && ob.OwnAddr(a)
}

// blockableNet reports whether every address of p may be blocked: a Blocker without BlockableNet protects every range.
func (s *Service) blockableNet(p netip.Prefix) bool {
	if s.o.Blocker == nil {
		return true
	}
	nb, ok := s.o.Blocker.(netBlocker)
	return ok && nb.BlockableNet(p)
}

// writeCaptcha makes the captcha marker files match want without the addresses in grace; it returns their number.
func (s *Service) writeCaptcha(want map[netip.Addr]struct{}, full bool) int {
	if s.o.CaptchaDir == "" {
		return 0
	}
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	s.mu.Lock()
	now := s.now()
	for a := range want {
		if until, ok := s.grace[a]; ok && now.Before(until) {
			delete(want, a)
		}
	}
	s.mu.Unlock()
	if full || s.capFiles == nil {
		if err := syncDir(s.o.CaptchaDir, want); err != nil {
			s.logError("crowdsec: syncing the captcha directory failed", err)
			s.capFiles = nil
			return len(want)
		}
		s.capFiles = want
		return len(want)
	}
	var errs []error
	for a := range s.capFiles {
		if _, ok := want[a]; !ok {
			errs = append(errs, removeFiles(s.o.CaptchaDir, a))
		}
	}
	for a := range want {
		if _, ok := s.capFiles[a]; !ok {
			errs = append(errs, addFiles(s.o.CaptchaDir, a))
		}
	}
	if err := errors.Join(errs...); err != nil {
		s.logError("crowdsec: updating captcha files failed", err)
		s.capFiles = nil
		return len(want)
	}
	s.capFiles = want
	return len(want)
}

// Solved records a solved captcha of a: its marker files go away at once and come back only after the grace time.
func (s *Service) Solved(a netip.Addr) {
	a = a.WithZone("").Unmap()
	s.mu.Lock()
	s.grace[a] = s.now().Add(time.Duration(s.set.Grace()) * time.Minute)
	s.mu.Unlock()
	if s.o.CaptchaDir == "" {
		return
	}
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	if err := removeFiles(s.o.CaptchaDir, a); err != nil {
		s.logError("crowdsec: removing captcha files failed", err)
	}
	if s.capFiles != nil {
		delete(s.capFiles, a)
	}
}

// CaptchaConfig returns the captcha provider, site key and secret; ok false while captcha decisions do not apply.
func (s *Service) CaptchaConfig() (provider, siteKey, secret string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.set.Enabled || !s.captchaOnLocked() {
		return "", "", "", false
	}
	return s.set.CaptchaProvider, s.set.CaptchaSiteID, s.sec.captchaSecret, true
}

// AppSecConfig returns the AppSec URL and the bouncer key; ok false while CrowdSec is off or has no key.
func (s *Service) AppSecConfig() (appsecURL, key string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.set.EffectiveAppSecURL()
	if !s.set.Enabled || s.key == "" || u == "" {
		return "", "", false
	}
	return u, s.key, true
}

func backoff(poll time.Duration, failures int) time.Duration {
	d := poll
	for range failures {
		if d >= maxBackoff {
			break
		}
		d *= 2
	}
	return min(d, maxBackoff)
}

func (s *Service) unreachableEvent(lapiURL, class string, rejected bool, now time.Time) *events.Event {
	host := lapiURL
	if u, err := url.Parse(lapiURL); err == nil && u.Host != "" {
		host = u.Host
	}
	since := s.failSince.UTC().Format(time.RFC3339)
	msg := fmt.Sprintf("npme could not get decisions from the CrowdSec Local API at %s since %s (%s). The current blocks stay.", host, since, class)
	if rejected {
		msg = fmt.Sprintf("The CrowdSec Local API at %s rejected the bouncer key. Create a key with \"cscli bouncers add npme\" and save it in the CrowdSec settings. The current blocks stay.", host)
	}
	return &events.Event{
		Type: events.CrowdSecLAPIUnreachable, Key: "lapi", Title: "CrowdSec not reachable", Message: msg,
		Fields: map[string]string{"lapi_host": host, "error": class, "since": since},
		Path:   settingsPath, Time: now,
	}
}

// writeFiles makes the marker files match want: the whole directory after a full sync (or after a file error),
// else only the addresses that changed.
func (s *Service) writeFiles(want map[netip.Addr]struct{}, full bool) {
	if full || s.dirDirty || s.files == nil {
		if err := syncDir(s.o.Dir, want); err != nil {
			s.logError("crowdsec: syncing the block directory failed", err)
			s.dirDirty = true
		} else {
			s.dirDirty = false
		}
		s.files = want
		return
	}
	var errs []error
	for a := range s.files {
		if _, ok := want[a]; !ok {
			errs = append(errs, removeFiles(s.o.Dir, a))
		}
	}
	for a := range want {
		if _, ok := s.files[a]; !ok {
			errs = append(errs, addFiles(s.o.Dir, a))
		}
	}
	if err := errors.Join(errs...); err != nil {
		s.logError("crowdsec: updating block files failed", err)
		s.dirDirty = true
	}
	s.files = want
}

// logError logs at most once per minute.
func (s *Service) logError(msg string, err error) {
	now := s.now().UnixMilli()
	prev := s.lastErrLog.Load()
	if (prev == 0 || now-prev >= time.Minute.Milliseconds()) && s.lastErrLog.CompareAndSwap(prev, now) {
		s.log.Error(msg, "error", err)
	}
}

// SetBlocker sets the Blocker (the scanner, created after this service). Call it before Load and Run.
func (s *Service) SetBlocker(b Blocker) { s.o.Blocker = b }

// ActiveFor returns the applied ban and captcha decisions that cover each address of addrs (canonical form), newest
// (highest ID) first: decisions of the ip scope by their address, range decisions (also those of the range file) when
// the range contains it. A protected address (never blocked) gets none.
func (s *Service) ActiveFor(addrs []netip.Addr) map[netip.Addr][]DecisionView {
	want := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		want[a.WithZone("").Unmap()] = struct{}{}
	}
	out := map[netip.Addr][]DecisionView{}
	now := s.o.Now()
	s.mu.Lock()
	for id, x := range s.tab.byID {
		if _, gone := s.removed[id]; gone || x.skip != "" || x.static != "" || !x.prefix.IsValid() || !now.Before(x.until) {
			continue
		}
		if t := typeClass(x.d.Type); t != TypeBan && t != TypeCaptcha {
			continue
		}
		v := DecisionView{ID: id, Type: x.d.Type, Origin: x.d.Origin, Scenario: x.d.Scenario, Scope: x.d.Scope, Value: x.d.Value,
			Until: x.until.UnixMilli(), Applied: true}
		if x.prefix.IsSingleIP() {
			if _, ok := want[x.prefix.Addr()]; ok {
				out[x.prefix.Addr()] = append(out[x.prefix.Addr()], v)
			}
			continue
		}
		for a := range want {
			if x.prefix.Contains(a) {
				out[a] = append(out[a], v)
			}
		}
	}
	s.mu.Unlock()
	for a, l := range out {
		if builtinProtected(a) || !s.blockable(a) {
			delete(out, a)
			continue
		}
		slices.SortFunc(l, func(x, y DecisionView) int { return cmp.Compare(y.ID, x.ID) })
	}
	return out
}
