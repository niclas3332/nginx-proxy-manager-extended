// Package nginx renders nginx configuration files from a hosts.State.
package nginx

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

var tmpl = template.Must(template.ParseFS(templateFS, "templates/*.tmpl"))

// Options configure the rendering.
type Options struct {
	GenDir       string // absolute dir the files will be written to (used in include paths)
	RunDir       string // pid, temp paths, cache
	HTTPPort     int
	HTTPSPort    int    // must differ from HTTPPort
	CertsDir     string // absolute; certificates live in <CertsDir>/<id>/{fullchain,privkey}.pem
	ACMEWebroot  string // absolute; HTTP-01 challenge files, served under /.well-known/acme-challenge/
	IPv6         bool
	Resolver     string // "" = no resolver: name upstreams use plain proxy_pass
	StreamModule string // path to ngx_stream_module.so; "" = stream unsupported
	MimeTypes    string // path; "" = minimal inline types
	AdminSocket  string // absolute path of the admin API unix socket; needed once an admin host has a ready certificate
	StatusSocket string // absolute path of the status page unix socket; needed for a status host
	SitesDir     string // absolute; a site is served from <SitesDir>/<site id>/current; needed for a site host
	DeploySocket string // absolute path of the deploy unix socket; needed for a host with a deploy endpoint
	FleetSocket  string // absolute path of the fleet unix socket; the admin host proxies /api/fleet/{pair,connect} to it
	// AppsDir is the absolute apps folder: a PHP app is served from <AppsDir>/<app id>/versions/<vid>/app/<document
	// root>. AppMarkerDir is the absolute folder of the health markers <app id>.up. Both are needed for an app host.
	AppsDir, AppMarkerDir string
	// AccessLogSocket is the absolute path of the unix datagram socket the JSON access log is sent to (syslog);
	// "" = access_log off. nginx -t and nginx itself do not need the socket to exist.
	AccessLogSocket string
	// ErrorLogSocket is the absolute path of the unix datagram socket the http and stream error logs (level error)
	// are sent to (syslog); "" = no error_log lines besides the main stderr log.
	ErrorLogSocket string
	// BlockDir is the absolute directory of the block marker files: a request from an address with a file
	// <BlockDir>/<$remote_addr> is closed with 444 (every HTTP server block except the admin host). "" = no block check.
	BlockDir string
	// CrowdSecBlockDir is the absolute directory of the CrowdSec marker files, checked right after BlockDir in the
	// same server blocks (P16b Ruling 25). "" = no CrowdSec check.
	CrowdSecBlockDir string
	// BlockNetFile is the absolute path of the range file (geo $npme_block_net, written by npme before nginx starts),
	// included in http{}; a request from a blocked range is closed with 444 like a marker file. "" = no range check.
	BlockNetFile string
	// UABlockFile is the absolute path of the user-agent file (map $http_user_agent $npme_ua_match, written by npme
	// before nginx starts), included in http{}: every server except the admin host and the HTTPS default server closes a
	// request of a blocked user agent with 444 (not on the ACME, deploy, git webhook and fleet paths). "" = no
	// user-agent check.
	UABlockFile string
	// CaptchaDir is the absolute directory of the CrowdSec captcha marker files: a request from an address with a file
	// <CaptchaDir>/<$remote_addr> is answered by the captcha page from CaptchaSocket (proxy, site and app hosts).
	// "" = no captcha check. CaptchaSocket is required with CaptchaDir.
	CaptchaDir, CaptchaSocket string
	// AppSecSocket is the absolute path of the AppSec unix socket: hosts with CrowdSecAppSec check every request
	// through it (auth_request). Required for such a host.
	AppSecSocket string
	// StubStatusSocket is the absolute path of the unix socket of the stub_status server (GET /status; nginx must
	// have --with-http_stub_status_module, see HasStubStatus): npme reads connections and requests from it for the
	// System page. "" = no status server.
	StubStatusSocket string
	// RateExemptFile is the absolute path of the file of the addresses that are never rate limited (geo
	// $npme_rl_exempt, written by npme before nginx starts from the scanner's never-block set), included in http{} while a
	// limit is in use. "" = every address is limited.
	RateExemptFile string
	// HTTP3: nginx has the HTTP/3 module (nginx -V lists --with-http_v3_module). Every TLS server of a host with HTTP/2
	// on (never the admin host) then also listens for QUIC on the HTTPS port and advertises it with Alt-Svc.
	HTTP3 bool
	// RedactSnippets renders every custom snippet as a "# snippet hidden" comment. For diffs shown to callers
	// without hosts:snippets; never for a config that nginx loads.
	RedactSnippets bool
}

// Files maps relative paths ("nginx.conf", "http/<host-id>.conf", "stream/<host-id>.conf", "htpasswd/<acl-id>") to content.
type Files map[string][]byte

var (
	// ErrProfilesConflict: X-Real-IP cannot be combined with another header in one host.
	ErrProfilesConflict = fmt.Errorf("proxy profiles: X-Real-IP cannot be combined with another header: %w", hosts.ErrInvalid)
	// ErrStreamUnsupported: a stream host is enabled but nginx has no stream module.
	ErrStreamUnsupported = fmt.Errorf("stream hosts are not supported by this nginx: %w", hosts.ErrInvalid)
)

var (
	pathOptRe     = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
	resolverOptRe = regexp.MustCompile(`^[A-Za-z0-9.:\[\] _-]+$`)
	// appRefRe and docRootRe are the allow-lists for the app values (from the apps table) that reach a config path.
	appRefRe  = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	docRootRe = regexp.MustCompile(`^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`)
	// slugRe is the allow-list for preview slugs (one DNS label); "-" (the label map's default) never matches.
	slugRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	// cachedExt is the regex location for static files of a host with caching.
	cachedExt = `~* \.(css|js|mjs|png|jpe?g|gif|ico|svg|webp|avif|woff2?|ttf)$`
)

// Validate checks the options as Render does. GenDir must be set (any absolute path of a generation).
func (o Options) Validate() error {
	for name, p := range map[string]string{"GenDir": o.GenDir, "RunDir": o.RunDir, "CertsDir": o.CertsDir, "ACMEWebroot": o.ACMEWebroot, "StreamModule": o.StreamModule, "MimeTypes": o.MimeTypes, "AdminSocket": o.AdminSocket, "StatusSocket": o.StatusSocket, "SitesDir": o.SitesDir, "DeploySocket": o.DeploySocket, "FleetSocket": o.FleetSocket, "AppsDir": o.AppsDir, "AppMarkerDir": o.AppMarkerDir, "AccessLogSocket": o.AccessLogSocket, "ErrorLogSocket": o.ErrorLogSocket, "BlockDir": o.BlockDir, "CrowdSecBlockDir": o.CrowdSecBlockDir, "BlockNetFile": o.BlockNetFile, "UABlockFile": o.UABlockFile, "CaptchaDir": o.CaptchaDir, "CaptchaSocket": o.CaptchaSocket, "AppSecSocket": o.AppSecSocket, "StubStatusSocket": o.StubStatusSocket, "RateExemptFile": o.RateExemptFile} {
		if p != "" && !pathOptRe.MatchString(p) {
			return fmt.Errorf("nginx options: %s contains characters that are not allowed in a config path", name)
		}
	}
	if !filepath.IsAbs(o.GenDir) || !filepath.IsAbs(o.RunDir) || !filepath.IsAbs(o.CertsDir) || !filepath.IsAbs(o.ACMEWebroot) {
		return errors.New("nginx options: GenDir, RunDir, CertsDir and ACMEWebroot must be absolute paths")
	}
	if o.AdminSocket != "" && !filepath.IsAbs(o.AdminSocket) {
		return errors.New("nginx options: AdminSocket must be an absolute path")
	}
	if o.StatusSocket != "" && !filepath.IsAbs(o.StatusSocket) {
		return errors.New("nginx options: StatusSocket must be an absolute path")
	}
	if o.SitesDir != "" && !filepath.IsAbs(o.SitesDir) {
		return errors.New("nginx options: SitesDir must be an absolute path")
	}
	if o.DeploySocket != "" && !filepath.IsAbs(o.DeploySocket) {
		return errors.New("nginx options: DeploySocket must be an absolute path")
	}
	if o.FleetSocket != "" && !filepath.IsAbs(o.FleetSocket) {
		return errors.New("nginx options: FleetSocket must be an absolute path")
	}
	if o.AppsDir != "" && !filepath.IsAbs(o.AppsDir) {
		return errors.New("nginx options: AppsDir must be an absolute path")
	}
	if o.AppMarkerDir != "" && !filepath.IsAbs(o.AppMarkerDir) {
		return errors.New("nginx options: AppMarkerDir must be an absolute path")
	}
	if o.AccessLogSocket != "" && !filepath.IsAbs(o.AccessLogSocket) {
		return errors.New("nginx options: AccessLogSocket must be an absolute path")
	}
	if o.ErrorLogSocket != "" && !filepath.IsAbs(o.ErrorLogSocket) {
		return errors.New("nginx options: ErrorLogSocket must be an absolute path")
	}
	if o.BlockDir != "" && !filepath.IsAbs(o.BlockDir) {
		return errors.New("nginx options: BlockDir must be an absolute path")
	}
	if o.CrowdSecBlockDir != "" && !filepath.IsAbs(o.CrowdSecBlockDir) {
		return errors.New("nginx options: CrowdSecBlockDir must be an absolute path")
	}
	for name, p := range map[string]string{"BlockNetFile": o.BlockNetFile, "UABlockFile": o.UABlockFile, "CaptchaDir": o.CaptchaDir, "CaptchaSocket": o.CaptchaSocket, "AppSecSocket": o.AppSecSocket, "StubStatusSocket": o.StubStatusSocket, "RateExemptFile": o.RateExemptFile} {
		if p != "" && !filepath.IsAbs(p) {
			return fmt.Errorf("nginx options: %s must be an absolute path", name)
		}
	}
	if o.CaptchaDir != "" && o.CaptchaSocket == "" {
		return errors.New("nginx options: CaptchaSocket is required with CaptchaDir")
	}
	if o.HTTPPort < 1 || o.HTTPPort > 65535 {
		return errors.New("nginx options: HTTPPort must be between 1 and 65535")
	}
	if o.HTTPSPort < 1 || o.HTTPSPort > 65535 {
		return errors.New("nginx options: HTTPSPort must be between 1 and 65535")
	}
	if o.HTTPSPort == o.HTTPPort {
		return errors.New("nginx options: HTTPSPort and HTTPPort must differ")
	}
	if o.Resolver != "" && !resolverOptRe.MatchString(o.Resolver) {
		return errors.New("nginx options: Resolver contains characters that are not allowed")
	}
	return nil
}

// --- template data ---

// geoView is a network restriction: geo Var is 1 for allowed clients; map DenyVar is 1 for a denied request that is
// not an ACME challenge (nginx "if" takes a single variable, so the combination needs its own map). Fleet (admin host
// with the fleet socket) also lets /api/fleet/{pair,connect} through: they authenticate with the pairing secret or a
// pinned SSH key, and a controller or peer from another network must reach them.
type geoView struct {
	Var     string
	DenyVar string
	CIDRs   []string
	Fleet   bool
}

type mainView struct {
	Options
	ACMERoot       string
	AppSec         string // always "": the default server has no AppSec check (shared acme template)
	Geos           []geoView
	TrustedProxies []string // union of the CIDRs of all enabled proxy profiles
	// H3Guard are the domains of every rendered HTTP host without a QUIC listen (Options.HTTP3 only), joined for
	// server_name: see the guard server in nginx.conf.tmpl.
	H3Guard string
	PIDFile string // PIDFile(RunDir)
	// Limits are the zones and maps of the DoS limits (nil = no limit in use); DefaultLimits the limits of the plain-HTTP
	// default server.
	Limits        *limitsView
	DefaultLimits serverLimits
	// Blocked and Limited are the default server's answers (the instance setting); PageGuard and PageFile as in
	// serverView and the $npme_page_file map of the site pages (any server serves one).
	Blocked   respView
	Limited   *respView
	PageGuard bool
	PageFile  bool
	// DefaultPages and DefaultLimitResp are the templates "pages" and "limitresp" of the default server, indented for
	// its place in http{}.
	DefaultPages, DefaultLimitResp string
}

// tlsView is the HTTPS part of a server block, set only for hosts with a ready certificate.
type tlsView struct {
	Cert, Key  string
	HTTP2      bool
	HTTP3      bool // QUIC listen + Alt-Svc (Options.HTTP3 and HTTP2)
	ForceHTTPS bool
	HSTS       string // header value; "" = no HSTS
}

type realIPView struct {
	CIDRs     []string
	Header    string
	Recursive bool
}

type aclView struct {
	Satisfy  string // only when the list has users and rules
	Rules    []string
	DenyAll  bool
	AuthFile string
}

type upstreamView struct {
	URL   string
	Var   bool // resolve at request time through a variable
	HTTPS bool
}

type locationView struct {
	Match      string
	Upstream   upstreamView
	Websockets bool
	ClearAuth  bool
	CFHeader   bool // forward the verified real IP as CF-Connecting-IP
	Cache      bool
	HostID     string
	Snippet    string
	upstreamLimits
}

// upstreamLimits are the connection limits of a location that reaches the upstream: UpstreamConn concurrent requests
// of the host (0 = none) and, repeated because a location's limit_conn replaces the server's, ConnAddr connections
// per address.
type upstreamLimits struct {
	UpstreamConn int
	ConnAddr     int
}

// serverLimits are the DoS limits of a server block: the request rate zone (RateZone "" = none) with its burst, the
// instance-wide total per address, the connections per address (0 = none) and the upstream concurrency of its proxied
// and app locations (in upstreamLimits).
type serverLimits struct {
	RateZone   string
	RateBurst  int
	Total      bool
	TotalBurst int
	upstreamLimits
}

// Limited reports whether a request rate limit applies (then the server sends Retry-After with a 429).
func (l serverLimits) Limited() bool { return l.RateZone != "" || l.Total }

// rateZone is one limit_req_zone keyed by address and host: one per distinct rate.
type rateZone struct {
	Name string
	Rate int
}

// limitsView are the http{} directives of the DoS limits.
type limitsView struct {
	// SkipBlocked: a server answers blocked addresses with a site page, which runs after the limits (an internal
	// redirect): the keys of a blocked request are empty, so it is never limited.
	SkipBlocked bool
	ExemptFile  string
	Zones       []rateZone
	TotalRate   int // 0 = no total zone
	ConnAddr    bool
	ConnHost    bool
}

// MaxRateZones is the most distinct request rates (the shared default and the own rates of hosts) a config holds.
const MaxRateZones = 16

// rateZoneName is the zone of a request rate.
func rateZoneName(rate int) string { return "npme_rl_" + strconv.Itoa(rate) }

type serverView struct {
	ID               string
	Listens          []string
	Names            string
	RealIP           *realIPView
	NetVar           string
	NetReturn        string
	BlockExploits    bool
	ACL              *aclView
	Locations        []locationView
	Return           string
	Snippet          string
	ACMERoot         string
	TLS              *tlsView
	BlockDir         string // "" = no block check (admin host)
	CrowdSecBlockDir string // "" = no CrowdSec check (admin host)
	BlockNet         bool   // check $npme_block_net (not on the admin host)
	UABlock          bool   // check $npme_ua_hit (not on the admin host)
	// CaptchaDir and CaptchaSocket: the CrowdSec captcha check and its location (proxy, site and app hosts).
	CaptchaDir, CaptchaSocket string
	// AppSec is the AppSec socket for a host with CrowdSecAppSec: auth_request to location = /.npme-appsec.
	AppSec       string
	DeploySocket string // set for a host with a deploy endpoint: renders location = /api/deploy
	// SecurityHeaders are added at server level (never in a location: that would drop them, see the site template).
	// HideDirective (proxy_hide_header or fastcgi_hide_header) removes the same headers from the upstream's answer,
	// so a response never carries one twice; "" for hosts without an upstream (sites).
	SecurityHeaders []header
	HideDirective   string
	// HID is the value of $npme_hid (the host ID; the key of the DoS limits).
	HID string
	serverLimits
	// Blocked is the answer of the block checks; Limited the answer of the DoS limits (nil without a limit); PageGuard
	// renders the page guard (the server serves a site page, see respView).
	Blocked   respView
	Limited   *respView
	PageGuard bool
}

// header is one response header nginx adds.
type header struct{ Name, Value string }

// securityHeaders are the fixed header sets of the security header presets (hosts.Host.SecurityHeaders). No CSP: it
// depends on the app (a snippet can add one).
var securityHeaders = map[string][]header{
	hosts.SecurityHeadersBasic: {
		{"X-Content-Type-Options", "nosniff"},
		{"X-Frame-Options", "SAMEORIGIN"},
		{"Referrer-Policy", "strict-origin-when-cross-origin"},
	},
	hosts.SecurityHeadersStrict: {
		{"X-Content-Type-Options", "nosniff"},
		{"X-Frame-Options", "DENY"},
		{"Referrer-Policy", "no-referrer"},
		{"Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"},
		{"Cross-Origin-Opener-Policy", "same-origin"},
		{"X-Permitted-Cross-Domain-Policies", "none"},
	},
}

// adminView is the server block of the admin host. Socket is set only with a ready certificate.
type adminView struct {
	serverView
	Socket      string
	FleetSocket string
	ClearAuth   bool
}

// siteView is the server block of a site host: static files from Root (<SitesDir>/<site id>/current, or
// <SitesDir>/<site id>/previews/$<Preview.Var> on a preview host).
type siteView struct {
	serverView
	Root             string
	SPA, CacheAssets bool
	Preview          *previewView
}

// previewView holds the maps of a preview host, rendered before its server block. Var (npme_pv_<32 hex of the host
// id>) is the leftmost label of $host when the rest is the preview domain (DomainRegex, escaped), else "-". App preview
// hosts map Var to the preview's port (PortVar) and, for PHP, to its document root (RootVar); "" = no such preview.
type previewView struct {
	Var              string
	DomainRegex      string
	PortVar, RootVar string // app preview hosts only; RootVar only for PHP
	Slugs            []slugTarget
}

// slugTarget is one preview of an app preview host: its slug, instance port and (PHP) document root.
type slugTarget struct {
	Slug string
	Port int
	Root string
}

// appView is the server block of an app host. Target "" = no running instance or no active version: every request
// answers 503. Node: proxy_pass to Target (127.0.0.1:<port>). PHP (PHP true): static files from Root, .php through
// FastCGI to Target. Requests to the app answer 503 while the health marker file Marker is missing. On a preview
// host (Preview set) Target, Root and Marker hold the variables of the preview maps and an unknown slug answers 404.
type appView struct {
	serverView
	Target              string
	PHP                 bool
	Root, Marker        string
	AppsDir             string // PHP: symlinks below it are checked (disable_symlinks from=)
	Websockets          bool
	UploadMaxMB         int
	MaxBodyMB           int  // Node: client_max_body_size in MiB; 0 or 1 = nginx's default (no line)
	ClearAuth, CFHeader bool // as in locationView
	Preview             *previewView
}

// honeypotView is the server block of a honeypot host: Response is close (444), not_found (404), it_works (200) or
// site (Page: a static site with its status; a site this instance does not have answers not_found).
type honeypotView struct {
	serverView
	Response string
	Page     *respView
}

// statusView is the server block of a status host: its only location proxies to the status page socket.
type statusView struct {
	serverView
	Socket string
}

type streamView struct {
	ID         string
	Listens    []string
	Allow      []string
	Restricted bool
	Resolver   string
	Var        string
	Target     string
	Snippet    string
}

// hostVar maps a host ID to its nginx variable suffix. Injective because IDs never contain "_".
func hostVar(id string) string { return strings.ReplaceAll(id, "-", "_") }

func hostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func isIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

func trimSnippet(s string) string { return strings.TrimRight(s, "\r\n") }

// snippet is the text a snippet renders as: itself, or a placeholder comment when snippets are redacted.
func (r *renderer) snippet(s string) string {
	s = trimSnippet(s)
	if s != "" && r.o.RedactSnippets {
		return "    # snippet hidden"
	}
	return s
}

// bracketIPv6 puts IPv6 addresses of a resolver list in brackets: nginx reads "resolver ::1" as host ":" port "1".
func bracketIPv6(resolver string) string {
	fields := strings.Fields(resolver)
	for i, f := range fields {
		if a, err := netip.ParseAddr(f); err == nil && a.Is6() {
			fields[i] = "[" + f + "]"
		}
	}
	return strings.Join(fields, " ")
}

// maskedCIDRs masks, sorts and deduplicates CIDRs.
func maskedCIDRs(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, c := range in {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("cidr %q: %w", c, hosts.ErrInvalid)
		}
		out = append(out, p.Masked().String())
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}

type renderer struct {
	st        hosts.State
	o         Options
	acls      map[string]*hosts.AccessList
	networks  map[string]*hosts.Network
	files     Files
	geos      []geoView
	h3Guard   []string     // domains of hosts without a QUIC listen
	rates     map[int]bool // the request rates of the rendered limits (one zone each)
	connAddr  bool         // a server limits the connections per address
	connHost  bool         // a location limits the upstream concurrency
	pages     bool         // a server serves a site page ($npme_page_file)
	blockSite bool         // a server answers blocked addresses with a site page (the limit keys skip blocked requests)
}

// Render turns the state into nginx config files. Disabled hosts are not rendered.
// Every rendered host and every object it references is validated first; errors wrap hosts.ErrInvalid.
func Render(st hosts.State, o Options) (Files, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	o.Resolver = bracketIPv6(o.Resolver)
	if err := validGlobalLimits(st.Limits); err != nil {
		return nil, err
	}
	r := &renderer{st: st, o: o, files: Files{}, acls: map[string]*hosts.AccessList{}, networks: map[string]*hosts.Network{}, rates: map[int]bool{}}
	for i := range st.AccessLists {
		r.acls[st.AccessLists[i].ID] = &st.AccessLists[i]
	}
	for i := range st.Networks {
		r.networks[st.Networks[i].ID] = &st.Networks[i]
	}

	hs := slices.Clone(st.Hosts)
	slices.SortFunc(hs, func(a, b hosts.Host) int { return strings.Compare(a.ID, b.ID) })
	seen := map[string]bool{}
	for _, h := range hs {
		if !h.Enabled {
			continue
		}
		if err := h.Validate(); err != nil {
			return nil, fmt.Errorf("host %q: %w", h.ID, err)
		}
		if h.ID == "" {
			return nil, &hosts.ValidationError{Field: "id", Reason: "required for rendering"}
		}
		if seen[h.ID] {
			return nil, &hosts.ValidationError{Field: "id", Reason: "duplicate host id " + h.ID}
		}
		seen[h.ID] = true
		if err := r.renderHost(h); err != nil {
			return nil, fmt.Errorf("host %q: %w", h.ID, err)
		}
	}

	trusted, err := r.trustedProxies()
	if err != nil {
		return nil, err
	}
	mv := mainView{Options: o, ACMERoot: o.ACMEWebroot, Geos: r.geos, TrustedProxies: trusted,
		H3Guard: strings.Join(r.h3Guard, " "), PIDFile: PIDFile(o.RunDir)}
	// the plain-HTTP default server uses the shared rate and the total
	if gl := st.Limits; gl.Enabled {
		mv.DefaultLimits.RateZone, mv.DefaultLimits.RateBurst = r.useRate(gl.Rate), gl.Burst
	}
	mv.DefaultLimits.Total, mv.DefaultLimits.TotalBurst = st.Limits.Total, st.Limits.TotalBurst
	if o.BlockDir != "" || o.CrowdSecBlockDir != "" || o.BlockNetFile != "" || o.UABlockFile != "" {
		mv.Blocked = r.blockedView(nil)
	}
	mv.Limited = r.limitedView(nil, mv.DefaultLimits)
	mv.PageGuard = mv.Blocked.Kind == hosts.ResponseSite || (mv.Limited != nil && mv.Limited.Kind == hosts.ResponseSite)
	if mv.DefaultPages, err = executeIndented("pages", serverView{Blocked: mv.Blocked, Limited: mv.Limited}); err != nil {
		return nil, err
	}
	if mv.Limited != nil {
		if mv.DefaultLimitResp, err = executeIndented("limitresp", *mv.Limited); err != nil {
			return nil, err
		}
	}
	if mv.Limits, err = r.limitsView(); err != nil {
		return nil, err
	}
	mv.PageFile = r.pages
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "nginx.conf.tmpl", mv); err != nil {
		return nil, err
	}
	r.files["nginx.conf"] = buf.Bytes()
	return r.files, nil
}

// trustedProxies returns the masked union of the CIDRs of all enabled proxy profiles. Only requests that come
// directly from these addresses may set X-Forwarded-Proto.
func (r *renderer) trustedProxies() ([]string, error) {
	var raw []string
	for _, p := range r.st.Profiles {
		if !p.Enabled {
			continue
		}
		if err := p.Validate(); err != nil {
			return nil, fmt.Errorf("proxy profile %q: %w", p.ID, err)
		}
		raw = append(raw, p.CIDRs...)
	}
	return maskedCIDRs(raw)
}

// executeIndented runs a server-level template and indents every line by four spaces (for the default servers inside
// http{}).
func executeIndented(name string, data any) (string, error) {
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		return "", err
	}
	return strings.ReplaceAll(buf.String(), "\n    ", "\n        "), nil
}

func (r *renderer) execute(name, file string, data any) error {
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		return err
	}
	r.files[file] = buf.Bytes()
	return nil
}

func (r *renderer) renderHost(h hosts.Host) error {
	if h.Kind == hosts.KindStream {
		return r.renderStream(h)
	}
	v := serverView{
		ID:       h.ID,
		HID:      h.ID,
		Names:    strings.Join(h.Domains, " "),
		Snippet:  r.snippet(h.Snippet),
		Listens:  []string{strconv.Itoa(r.o.HTTPPort)},
		ACMERoot: r.o.ACMEWebroot,
		// Validate allows a preset only on proxy, site and app hosts
		SecurityHeaders: securityHeaders[h.SecurityHeaders],
	}
	if h.Kind != hosts.KindAdmin { // a blocked owner must still reach the admin host to unblock
		v.BlockDir, v.CrowdSecBlockDir, v.BlockNet = r.o.BlockDir, r.o.CrowdSecBlockDir, r.o.BlockNetFile != ""
		v.UABlock = r.o.UABlockFile != ""
	}
	if h.Kind == hosts.KindProxy || h.Kind == hosts.KindSite || h.Kind == hosts.KindApp {
		v.CaptchaDir, v.CaptchaSocket = r.o.CaptchaDir, r.o.CaptchaSocket
		v.serverLimits = r.hostLimits(h)
	}
	if h.CrowdSecAppSec {
		if r.o.AppSecSocket == "" {
			return errors.New("nginx options: AppSecSocket is required for a host with CrowdSec AppSec")
		}
		v.AppSec = r.o.AppSecSocket
	}
	if v.BlockDir != "" || v.CrowdSecBlockDir != "" || v.BlockNet || v.UABlock {
		v.Blocked = r.blockedView(&h)
		v.Blocked.AppSec = v.AppSec != ""
	}
	if v.Limited = r.limitedView(&h, v.serverLimits); v.Limited != nil {
		v.Limited.AppSec = v.AppSec != ""
	}
	v.PageGuard = v.Blocked.Kind == hosts.ResponseSite || (v.Limited != nil && v.Limited.Kind == hosts.ResponseSite)
	if r.o.IPv6 {
		v.Listens = append(v.Listens, "[::]:"+strconv.Itoa(r.o.HTTPPort))
	}
	if h.CertificateID != "" && r.st.ReadyCerts[h.CertificateID] {
		dir := r.o.CertsDir + "/" + h.CertificateID
		v.TLS = &tlsView{Cert: dir + "/fullchain.pem", Key: dir + "/privkey.pem", HTTP2: h.TLS.HTTP2, ForceHTTPS: h.TLS.ForceHTTPS}
		if h.Kind == hosts.KindAdmin { // the admin host ignores the TLS options
			v.TLS.HTTP2, v.TLS.ForceHTTPS = true, true
			v.TLS.HSTS = "max-age=63072000"
		} else if h.TLS.HSTS {
			v.TLS.HSTS = "max-age=63072000"
			if h.TLS.HSTSSubdomains {
				v.TLS.HSTS += "; includeSubDomains"
			}
		}
		// Never on the admin host: an HTTP/3 request has no Host header in nginx, so X-Forwarded-Host would lose the
		// published port and the admin origin (passkeys, OIDC, OAuth) would break on a port other than 443.
		// Never on a honeypot either: a QUIC handshake alone is not logged (Ruling R14).
		v.TLS.HTTP3 = r.o.HTTP3 && v.TLS.HTTP2 && h.Kind != hosts.KindAdmin && h.Kind != hosts.KindHoneypot
		addrs := []string{strconv.Itoa(r.o.HTTPSPort)}
		if r.o.IPv6 {
			addrs = append(addrs, "[::]:"+strconv.Itoa(r.o.HTTPSPort))
		}
		for _, a := range addrs {
			v.Listens = append(v.Listens, a+" ssl")
			if v.TLS.HTTP3 { // reuseport only on the default server's quic listen (once per address and port)
				v.Listens = append(v.Listens, a+" quic")
			}
		}
	}
	if r.o.HTTP3 && (v.TLS == nil || !v.TLS.HTTP3) {
		r.h3Guard = append(r.h3Guard, h.Domains...)
	}

	var err error
	var cf bool
	if v.RealIP, cf, err = r.realIP(h); err != nil {
		return err
	}
	cidrs, restricted, err := r.networkCIDRs(h.Network)
	if err != nil {
		return err
	}
	if restricted {
		v.NetVar = "npme_deny_" + hostVar(h.ID)
		v.NetReturn = map[string]string{"": "403", "403": "403", "404": "404", "close": "444"}[h.Network.Deny]
		r.geos = append(r.geos, geoView{Var: "npme_net_" + hostVar(h.ID), DenyVar: v.NetVar, CIDRs: cidrs,
			Fleet: h.Kind == hosts.KindAdmin && v.TLS != nil && r.o.FleetSocket != ""})
	}
	var clearAuth bool
	if v.ACL, clearAuth, err = r.accessList(h); err != nil {
		return err
	}
	if v.AppSec != "" && v.ACL != nil && v.ACL.Satisfy == "any" {
		// with satisfy any an allowed AppSec check alone would grant access (skipping basic auth and the IP rules)
		return &hosts.ValidationError{Field: "crowdsec_appsec", Reason: "cannot be combined with an access list that is satisfied by any rule (satisfy any)"}
	}
	if h.DeployEndpoint {
		if r.o.DeploySocket == "" {
			return errors.New("nginx options: DeploySocket is required for a deploy endpoint")
		}
		v.DeploySocket = r.o.DeploySocket
	}

	switch h.Kind {
	case hosts.KindProxy:
		p := h.Proxy
		v.BlockExploits = p.BlockExploits
		if len(v.SecurityHeaders) > 0 {
			v.HideDirective = "proxy_hide_header"
		}
		main := locationView{Match: "/", Upstream: r.upstream(p.Scheme, p.Host, p.Port), Websockets: p.Websockets, ClearAuth: clearAuth, CFHeader: cf, HostID: h.ID,
			upstreamLimits: v.upstreamLimits}
		v.Locations = append(v.Locations, main)
		if p.Caching {
			c := main
			c.Match = cachedExt
			c.Cache = true
			v.Locations = append(v.Locations, c)
		}
		for _, l := range p.Locations {
			lv := locationView{Match: l.Path, Upstream: main.Upstream, Websockets: p.Websockets, ClearAuth: clearAuth, CFHeader: cf, HostID: h.ID, Snippet: r.snippet(l.Snippet),
				upstreamLimits: v.upstreamLimits}
			if p.Caching {
				lv.Match = "^~ " + l.Path // a prefix location must beat the static file regex
			}
			if l.Host != "" {
				lv.Upstream = r.upstream(l.Scheme, l.Host, l.Port)
			}
			v.Locations = append(v.Locations, lv)
		}
		return r.execute("proxy.conf.tmpl", "http/"+h.ID+".conf", v)
	case hosts.KindRedirect:
		rd := h.Redirect
		scheme := rd.Scheme
		if scheme == "auto" {
			scheme = "$npme_proto"
		}
		dom := rd.Domain
		if a, err := netip.ParseAddr(dom); err == nil && a.Is6() {
			dom = "[" + dom + "]"
		}
		v.Return = fmt.Sprintf("%d %s://%s", rd.Code, scheme, dom)
		if rd.PreservePath {
			v.Return += "$request_uri"
		}
		return r.execute("redirect.conf.tmpl", "http/"+h.ID+".conf", v)
	case hosts.KindAdmin:
		av := adminView{serverView: v, ClearAuth: clearAuth}
		if v.TLS != nil {
			if r.o.AdminSocket == "" {
				return errors.New("nginx options: AdminSocket is required for an admin host")
			}
			av.Socket = r.o.AdminSocket
			av.FleetSocket = r.o.FleetSocket
		}
		return r.execute("admin.conf.tmpl", "http/"+h.ID+".conf", av)
	case hosts.KindStatus:
		if r.o.StatusSocket == "" {
			return errors.New("nginx options: StatusSocket is required for a status host")
		}
		return r.execute("status.conf.tmpl", "http/"+h.ID+".conf", statusView{serverView: v, Socket: r.o.StatusSocket})
	case hosts.KindSite:
		if r.o.SitesDir == "" {
			return errors.New("nginx options: SitesDir is required for a site host")
		}
		sv := siteView{serverView: v, Root: r.o.SitesDir + "/" + h.Site.SiteID + "/current", SPA: h.Site.SPA, CacheAssets: h.Site.CacheAssets}
		if h.Site.Previews { // the symlink previews/<slug> is switched like current (no reload); a missing one is 404
			pv := previewMap(h)
			sv.Preview, sv.Root = &pv, r.o.SitesDir+"/"+h.Site.SiteID+"/previews/$"+pv.Var
		}
		return r.execute("site.conf.tmpl", "http/"+h.ID+".conf", sv)
	case hosts.KindApp:
		av, err := r.appHostView(h, v)
		if err != nil {
			return err
		}
		av.ClearAuth, av.CFHeader = clearAuth, cf
		if len(av.SecurityHeaders) > 0 {
			av.HideDirective = "proxy_hide_header"
			if av.PHP {
				av.HideDirective = "fastcgi_hide_header"
			}
		}
		return r.execute("app.conf.tmpl", "http/"+h.ID+".conf", av)
	case hosts.KindHoneypot:
		// only the block checks guard it (no captcha, AppSec or limits: Validate refuses the rest); never a force-HTTPS
		// redirect or HSTS, so the first plain request is answered and logged
		if v.TLS != nil {
			v.TLS.ForceHTTPS, v.TLS.HSTS = false, ""
		}
		hv := honeypotView{serverView: v}
		hv.Page, hv.Response = r.honeypotPage(h.Honeypot)
		hv.PageGuard = hv.PageGuard || hv.Page != nil
		return r.execute("honeypot.conf.tmpl", "http/"+h.ID+".conf", hv)
	default: // dead
		return r.execute("dead.conf.tmpl", "http/"+h.ID+".conf", v)
	}
}

// appHostView builds the server block of an app host from its target in the state. An app without a target, port or
// active version gets Port 0 (503).
func (r *renderer) appHostView(h hosts.Host, v serverView) (appView, error) {
	if r.o.AppsDir == "" {
		return appView{}, errors.New("nginx options: AppsDir is required for an app host")
	}
	if r.o.AppMarkerDir == "" {
		return appView{}, errors.New("nginx options: AppMarkerDir is required for an app host")
	}
	id := h.App.AppID
	if h.App.Previews {
		return r.appPreviewView(h, v)
	}
	av := appView{serverView: v, Marker: r.o.AppMarkerDir + "/" + id + ".up", Websockets: h.App.Websockets}
	t, ok := r.st.Apps[id]
	if !ok || t.Port == 0 || t.VersionID == "" {
		return av, nil
	}
	if err := validAppPort("app.port", t.Port); err != nil {
		return appView{}, err
	}
	if !appRefRe.MatchString(t.VersionID) {
		return appView{}, &hosts.ValidationError{Field: "app.active_version_id", Reason: "not a valid id"}
	}
	av.Target = "127.0.0.1:" + strconv.Itoa(t.Port)
	switch t.Runtime {
	case "node":
		if err := nodeView(&av, t); err != nil {
			return appView{}, err
		}
	case "php":
		if err := r.phpView(&av, t); err != nil {
			return appView{}, err
		}
		av.Root = r.o.AppsDir + "/" + id + "/versions/" + t.VersionID + "/app" + docRootSuffix(t.DocumentRoot)
	default:
		return appView{}, &hosts.ValidationError{Field: "app.runtime", Reason: "must be node or php"}
	}
	return av, nil
}

// appPreviewView builds the server block of an app preview host: <slug>.<preview domain> reaches the preview instance
// of that slug (port and, for PHP, document root from the maps), gated by its marker <app id>~<slug>.up. Unknown slugs
// and an app without a target answer 404; the production instance is never served.
func (r *renderer) appPreviewView(h hosts.Host, v serverView) (appView, error) {
	id := h.App.AppID
	pv := previewMap(h)
	pv.PortVar = "npme_pvport_" + strings.ReplaceAll(h.ID, "-", "")
	av := appView{serverView: v, Websockets: h.App.Websockets, Preview: &pv,
		Marker: r.o.AppMarkerDir + "/" + id + "~$" + pv.Var + ".up", Target: "127.0.0.1:$" + pv.PortVar}
	t, ok := r.st.Apps[id]
	if !ok {
		return av, nil
	}
	switch t.Runtime {
	case "node":
		if err := nodeView(&av, t); err != nil {
			return appView{}, err
		}
	case "php":
		if err := r.phpView(&av, t); err != nil {
			return appView{}, err
		}
		pv.RootVar = "npme_pvroot_" + strings.ReplaceAll(h.ID, "-", "")
		av.Root = "$" + pv.RootVar
	default:
		return appView{}, &hosts.ValidationError{Field: "app.runtime", Reason: "must be node or php"}
	}
	for i, p := range t.Previews {
		field := fmt.Sprintf("app.previews[%d]", i)
		if !slugRe.MatchString(p.Slug) {
			return appView{}, &hosts.ValidationError{Field: field + ".slug", Reason: "not a valid preview slug"}
		}
		if err := validAppPort(field+".port", p.Port); err != nil {
			return appView{}, err
		}
		if !appRefRe.MatchString(p.VersionID) {
			return appView{}, &hosts.ValidationError{Field: field + ".version_id", Reason: "not a valid id"}
		}
		st := slugTarget{Slug: p.Slug, Port: p.Port}
		if pv.RootVar != "" {
			st.Root = r.o.AppsDir + "/" + id + "/previews/" + p.Slug + "/versions/" + p.VersionID + "/app" + docRootSuffix(t.DocumentRoot)
		}
		pv.Slugs = append(pv.Slugs, st)
	}
	return av, nil
}

// previewMap is the label map of a preview host (Validate guarantees exactly one domain *.<preview domain>).
func previewMap(h hosts.Host) previewView {
	return previewView{
		Var:         "npme_pv_" + strings.ReplaceAll(h.ID, "-", ""),
		DomainRegex: regexp.QuoteMeta(strings.TrimPrefix(h.Domains[0], "*.")),
	}
}

// nodeView sets the Node.js fields of an app host view: the largest request body (app max_body_mb, 1–10240 MiB).
func nodeView(av *appView, t hosts.AppTarget) error {
	if t.MaxBodyMB < 0 || t.MaxBodyMB > 10240 {
		return &hosts.ValidationError{Field: "app.max_body_mb", Reason: "must be between 1 and 10240"}
	}
	av.MaxBodyMB = t.MaxBodyMB
	return nil
}

// phpView sets the PHP fields of an app host view and checks the document root (the caller adds it to Root).
func (r *renderer) phpView(av *appView, t hosts.AppTarget) error {
	av.PHP, av.UploadMaxMB, av.AppsDir = true, t.UploadMaxMB, r.o.AppsDir
	if av.UploadMaxMB < 1 || av.UploadMaxMB > 1024 {
		return &hosts.ValidationError{Field: "app.php.upload_max_mb", Reason: "must be between 1 and 1024"}
	}
	if d := t.DocumentRoot; d != "" {
		if len(d) > 255 || !docRootRe.MatchString(d) || slices.ContainsFunc(strings.Split(d, "/"), func(s string) bool { return s == "." || s == ".." }) {
			return &hosts.ValidationError{Field: "app.php.document_root", Reason: "must be a relative folder without . or .."}
		}
	}
	return nil
}

// docRootSuffix is "/<document root>" or "" for the app folder itself.
func docRootSuffix(d string) string {
	if d == "" {
		return ""
	}
	return "/" + d
}

func validAppPort(field string, p int) error {
	if p < 1 || p > 65535 {
		return &hosts.ValidationError{Field: field, Reason: "port must be between 1 and 65535"}
	}
	return nil
}

func (r *renderer) upstream(scheme, host string, port int) upstreamView {
	return upstreamView{
		URL:   scheme + "://" + hostPort(host, port),
		Var:   r.o.Resolver != "" && !isIP(host),
		HTTPS: scheme == "https",
	}
}

func (r *renderer) renderStream(h hosts.Host) error {
	if r.o.StreamModule == "" {
		return fmt.Errorf("%w (host %s)", ErrStreamUnsupported, h.ID)
	}
	s := h.Stream
	if s.Protocol != "udp" && (s.Port == r.o.HTTPPort || s.Port == r.o.HTTPSPort) {
		return &hosts.ValidationError{Field: "stream.port", Reason: "port is used by the HTTP or HTTPS listener"}
	}
	if r.o.HTTP3 && s.Protocol != "tcp" && s.Port == r.o.HTTPSPort {
		return &hosts.ValidationError{Field: "stream.port", Reason: "the UDP side of the HTTPS port serves HTTP/3"}
	}
	v := streamView{ID: h.ID, Snippet: r.snippet(h.Snippet), Target: hostPort(s.Host, s.ForwardPort)}
	for _, proto := range []string{"tcp", "udp"} {
		if s.Protocol != proto && s.Protocol != "both" {
			continue
		}
		suffix := ""
		if proto == "udp" {
			suffix = " udp"
		}
		v.Listens = append(v.Listens, strconv.Itoa(s.Port)+suffix)
		if r.o.IPv6 {
			v.Listens = append(v.Listens, "[::]:"+strconv.Itoa(s.Port)+suffix)
		}
	}
	cidrs, restricted, err := r.networkCIDRs(h.Network)
	if err != nil {
		return err
	}
	v.Allow, v.Restricted = cidrs, restricted
	if r.o.Resolver != "" && !isIP(s.Host) {
		v.Resolver = r.o.Resolver
		v.Var = hostVar(h.ID)
	}
	return r.execute("stream.conf.tmpl", "stream/"+h.ID+".conf", v)
}

// networkCIDRs returns the allowed CIDRs of a policy. restricted is false for mode everyone.
func (r *renderer) networkCIDRs(p hosts.NetworkPolicy) (cidrs []string, restricted bool, err error) {
	var raw []string
	switch p.Mode {
	case "everyone":
		return nil, false, nil
	case "local":
		raw = hosts.LocalCIDRs
	case "vpn":
		raw = hosts.VPNCIDRs
	case "custom":
		raw = slices.Clone(p.CIDRs)
		for i, id := range p.NetworkIDs {
			n, ok := r.networks[id]
			if !ok {
				return nil, false, &hosts.ValidationError{Field: fmt.Sprintf("network.network_ids[%d]", i), Reason: "unknown network " + id}
			}
			nc := *n
			if err := nc.Validate(); err != nil {
				return nil, false, fmt.Errorf("network %q: %w", id, err)
			}
			raw = append(raw, n.CIDRs...)
		}
	}
	cidrs, err = maskedCIDRs(raw)
	return cidrs, true, err
}

// realIP builds the real-IP block from the host's profiles (nil IDs = all enabled profiles).
func (r *renderer) realIP(h hosts.Host) (*realIPView, bool, error) {
	var profiles []hosts.ProxyProfile
	if h.ProxyProfileIDs == nil {
		for _, p := range r.st.Profiles {
			if p.Enabled {
				profiles = append(profiles, p)
			}
		}
	} else {
		for i, id := range h.ProxyProfileIDs {
			idx := slices.IndexFunc(r.st.Profiles, func(p hosts.ProxyProfile) bool { return p.ID == id })
			if idx < 0 {
				return nil, false, &hosts.ValidationError{Field: fmt.Sprintf("proxy_profile_ids[%d]", i), Reason: "unknown proxy profile " + id}
			}
			if r.st.Profiles[idx].Enabled {
				profiles = append(profiles, r.st.Profiles[idx])
			}
		}
	}
	headers := map[string]bool{}
	var raw []string
	for _, p := range profiles {
		if err := p.Validate(); err != nil {
			return nil, false, fmt.Errorf("proxy profile %q: %w", p.ID, err)
		}
		headers[p.Header] = true
		raw = append(raw, p.CIDRs...)
	}
	if len(headers) == 0 || len(raw) == 0 {
		return nil, false, nil
	}
	if headers["X-Real-IP"] && len(headers) > 1 {
		return nil, false, ErrProfilesConflict
	}
	cidrs, err := maskedCIDRs(raw)
	if err != nil {
		return nil, false, err
	}
	v := &realIPView{CIDRs: cidrs}
	switch {
	case headers["X-Forwarded-For"]:
		v.Header, v.Recursive = "X-Forwarded-For", true
	case headers["CF-Connecting-IP"]:
		v.Header = "CF-Connecting-IP"
	default:
		v.Header = "X-Real-IP"
	}
	return v, headers["CF-Connecting-IP"], nil
}

// accessList builds the access part of a server block and the htpasswd file. clearAuth is true when the
// Authorization header must not reach the upstream (list has users, PassAuth false).
func (r *renderer) accessList(h hosts.Host) (*aclView, bool, error) {
	if h.AccessListID == "" {
		return nil, false, nil
	}
	src, ok := r.acls[h.AccessListID]
	if !ok {
		return nil, false, &hosts.ValidationError{Field: "access_list_id", Reason: "unknown access list " + h.AccessListID}
	}
	al := *src
	if err := al.Validate(); err != nil {
		return nil, false, fmt.Errorf("access list %q: %w", al.ID, err)
	}
	if al.ID == "" {
		return nil, false, &hosts.ValidationError{Field: "access_list.id", Reason: "required for rendering"}
	}
	v := &aclView{}
	for _, rule := range al.Rules {
		p, err := netip.ParsePrefix(rule.CIDR)
		if err != nil {
			return nil, false, fmt.Errorf("access list %q: cidr %q: %w", al.ID, rule.CIDR, hosts.ErrInvalid)
		}
		v.Rules = append(v.Rules, rule.Action+" "+p.Masked().String())
		if rule.Action == "allow" {
			v.DenyAll = true
		}
	}
	hasUsers := len(al.Users) > 0
	if hasUsers {
		users := slices.Clone(al.Users)
		slices.SortFunc(users, func(a, b hosts.BasicUser) int { return strings.Compare(a.Username, b.Username) })
		var b strings.Builder
		for i, u := range users {
			if u.PasswordHash == "" {
				return nil, false, &hosts.ValidationError{Field: fmt.Sprintf("access_list.users[%d].password_hash", i), Reason: "missing password hash"}
			}
			b.WriteString(u.Username + ":" + u.PasswordHash + "\n")
		}
		r.files["htpasswd/"+al.ID] = []byte(b.String())
		v.AuthFile = r.o.GenDir + "/htpasswd/" + al.ID
	}
	if hasUsers && len(v.Rules) > 0 {
		v.Satisfy = al.Satisfy
	}
	if !hasUsers && len(v.Rules) == 0 {
		return nil, false, nil
	}
	return v, hasUsers && !al.PassAuth && (h.Kind == hosts.KindProxy || h.Kind == hosts.KindAdmin || h.Kind == hosts.KindApp), nil
}

// validGlobalLimits checks the global DoS defaults (the scanner normalizes them; this keeps garbage out of the config).
func validGlobalLimits(l Limits) error {
	bad := func(v, lo, hi int) bool { return v < lo || v > hi }
	switch {
	case l.Enabled && (bad(l.Rate, 1, hosts.MaxLimitRate) || bad(l.Burst, 0, hosts.MaxLimitBurst)),
		bad(l.UpstreamConcurrency, 0, hosts.MaxLimitConns) || bad(l.ConnPerAddress, 0, hosts.MaxLimitConns),
		l.Total && (bad(l.TotalRate, 1, hosts.MaxLimitRate) || bad(l.TotalBurst, 0, hosts.MaxLimitBurst)):
		return errors.New("nginx options: the global limits are out of range")
	}
	return nil
}

// TooManyRates is the error of more than MaxRateZones distinct request rates, for field.
func TooManyRates(field string) *hosts.ValidationError {
	return &hosts.ValidationError{Field: field, Reason: fmt.Sprintf(
		"Too many different request rates: at most %d (the default rate and the own rates of the hosts); use a rate another host uses", MaxRateZones)}
}

// RateZones returns the number of distinct request rates (one zone each) a render of hs with the global limits l
// uses: the global rate while it is on (the plain-HTTP default server always uses it) and the own rates of the enabled
// proxy, site and app hosts. It counts like the renderer, so a change can be checked before it is stored.
func RateZones(hs []hosts.Host, l Limits) int {
	rates := map[int]bool{}
	if l.Enabled {
		rates[l.Rate] = true
	}
	for _, h := range hs {
		if !h.Enabled || (h.Kind != hosts.KindProxy && h.Kind != hosts.KindSite && h.Kind != hosts.KindApp) {
			continue
		}
		if h.Limits.Rate.Mode == hosts.LimitOwn {
			rates[h.Limits.Rate.Value] = true
		}
	}
	return len(rates)
}

// Limits are the global DoS defaults (the scanner rule request_rate) the config is rendered with (hosts.State.Limits).
type Limits = hosts.GlobalLimits

// useRate registers a request rate and returns its zone.
func (r *renderer) useRate(rate int) string {
	r.rates[rate] = true
	return rateZoneName(rate)
}

// hostLimits returns the effective DoS limits of a proxy, site or app host: its own value, nothing for off, or the
// global default for inherit (a global default that is off or 0 sets nothing). The total applies to every one of them.
func (r *renderer) hostLimits(h hosts.Host) serverLimits {
	gl, hl := r.st.Limits, h.Limits
	var l serverLimits
	switch {
	case hl.Rate.Mode == hosts.LimitOwn:
		l.RateZone, l.RateBurst = r.useRate(hl.Rate.Value), hl.Rate.Burst
	case hl.Rate.IsInherit() && gl.Enabled:
		l.RateZone, l.RateBurst = r.useRate(gl.Rate), gl.Burst
	}
	l.Total, l.TotalBurst = gl.Total, gl.TotalBurst
	value := func(s hosts.LimitSetting, def int) int {
		switch {
		case s.Mode == hosts.LimitOwn:
			return s.Value
		case s.IsInherit():
			return def
		}
		return 0
	}
	l.ConnAddr = value(hl.ConnPerAddress, gl.ConnPerAddress)
	if h.Kind != hosts.KindSite {
		l.UpstreamConn = value(hl.UpstreamConcurrency, gl.UpstreamConcurrency)
	}
	r.connAddr = r.connAddr || l.ConnAddr > 0
	r.connHost = r.connHost || l.UpstreamConn > 0
	return l
}

// limitsView returns the http{} part of the limits in use; nil when no zone is in use. More than MaxRateZones distinct
// rates is a *hosts.ValidationError.
func (r *renderer) limitsView() (*limitsView, error) {
	if len(r.rates) > MaxRateZones {
		return nil, TooManyRates("limits.rate.value")
	}
	total := 0
	if r.st.Limits.Total {
		total = r.st.Limits.TotalRate
	}
	if len(r.rates) == 0 && total == 0 && !r.connAddr && !r.connHost {
		return nil, nil
	}
	v := &limitsView{ExemptFile: r.o.RateExemptFile, TotalRate: total, ConnAddr: r.connAddr, ConnHost: r.connHost, SkipBlocked: r.blockSite}
	for rate := range r.rates {
		v.Zones = append(v.Zones, rateZone{Name: rateZoneName(rate), Rate: rate})
	}
	slices.SortFunc(v.Zones, func(a, b rateZone) int { return a.Rate - b.Rate })
	return v, nil
}
