// Package configdoc is the YAML config document of npme (apiVersion npme/v2, kind Config; npme/v1 is still read): the
// export of networks, proxy profiles, access lists, DNS credentials, certificates and hosts, its strict parser and the
// import plan that matches the document objects to the stored ones by natural keys. YAML v2 adds sites, apps, git
// sources, notifications, uptime, saved analytics filters (segments) and settings, which run through the REST
// operations in process (REST). References between objects use names, never IDs. Field names are the snake_case JSON
// names of the REST bodies.
package configdoc

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
)

const (
	// APIVersion is what Export writes; Parse also reads APIVersionV1.
	APIVersion, APIVersionV1, KindConfig = "npme/v2", "npme/v1", "Config"
	// MaxBytes is the largest document Parse accepts.
	MaxBytes = 4 << 20
)

// Doc is one config document. Without Secrets it holds no secret value, no password hash, no private key, no
// certificate PEM and no snippet text; the *_omitted flags say what was left out.
type Doc struct {
	APIVersion  string    `yaml:"apiVersion"`
	Kind        string    `yaml:"kind"`
	ExportedAt  time.Time `yaml:"exported_at"`
	NPMEVersion string    `yaml:"npme_version"`
	Secrets     bool      `yaml:"secrets"`
	// Skipped lists what the export left out, one line each (for example hosts of kinds the document does not carry
	// or a section the caller may not read).
	Skipped        []string        `yaml:"skipped,omitempty"`
	Networks       []Network       `yaml:"networks,omitempty"`
	ProxyProfiles  []ProxyProfile  `yaml:"proxy_profiles,omitempty"`
	AccessLists    []AccessList    `yaml:"access_lists,omitempty"`
	DNSCredentials []DNSCredential `yaml:"dns_credentials,omitempty"`
	Certificates   []Certificate   `yaml:"certificates,omitempty"`
	// YAML v2 sections (doc_v2.go); a v1 document cannot carry them.
	Sites         []Site                    `yaml:"sites,omitempty"`
	Apps          []App                     `yaml:"apps,omitempty"`
	GitSources    []GitSource               `yaml:"git_sources,omitempty"`
	Notifications *Notifications            `yaml:"notifications,omitempty"`
	Uptime        *Uptime                   `yaml:"uptime,omitempty"`
	Segments      []Segment                 `yaml:"segments,omitempty"`
	Settings      map[string]map[string]any `yaml:"settings,omitempty"`
	Hosts         []Host                    `yaml:"hosts,omitempty"`
}

// Network is a named set of CIDRs.
type Network struct {
	Name  string   `yaml:"name"`
	CIDRs []string `yaml:"cidrs,omitempty"`
}

// ProxyProfile describes trusted proxies in front of npme.
type ProxyProfile struct {
	Name       string   `yaml:"name"`
	Kind       string   `yaml:"kind"`
	Header     string   `yaml:"header"`
	CIDRs      []string `yaml:"cidrs,omitempty"`
	Enabled    bool     `yaml:"enabled"`
	AutoUpdate bool     `yaml:"auto_update,omitempty"`
}

// AccessList is HTTP basic auth plus IP rules.
type AccessList struct {
	Name     string       `yaml:"name"`
	Satisfy  string       `yaml:"satisfy"`
	PassAuth bool         `yaml:"pass_auth,omitempty"`
	Users    []AccessUser `yaml:"users,omitempty"`
	Rules    []IPRule     `yaml:"rules,omitempty"`
}

// AccessUser is one basic auth user. Password is plain text (import only, hashed by npme); PasswordHash is the
// bcrypt hash as stored (exports with secrets). Without both, the import keeps the stored hash of the same username.
type AccessUser struct {
	Username     string `yaml:"username"`
	Password     string `yaml:"password,omitempty"`
	PasswordHash string `yaml:"password_hash,omitempty"`
}

// IPRule allows or denies a CIDR.
type IPRule struct {
	Action string `yaml:"action"`
	CIDR   string `yaml:"cidr"`
}

// DNSCredential holds the settings of one DNS provider. Values are only in exports with secrets.
type DNSCredential struct {
	Name          string            `yaml:"name"`
	Provider      string            `yaml:"provider"`
	Values        map[string]string `yaml:"values,omitempty"`
	ValuesOmitted bool              `yaml:"values_omitted,omitempty"`
}

// Certificate is an ACME or custom certificate. DNSCredential names the credential of the dns challenge. CertPEM and
// KeyPEM are only in exports with secrets; NotAfter is informational.
type Certificate struct {
	Name          string     `yaml:"name"`
	Source        string     `yaml:"source"`
	Domains       []string   `yaml:"domains,omitempty"`
	Challenge     string     `yaml:"challenge,omitempty"`
	DNSCredential string     `yaml:"dns_credential,omitempty"`
	Email         string     `yaml:"email,omitempty"`
	Staging       bool       `yaml:"staging,omitempty"`
	KeyType       string     `yaml:"key_type,omitempty"`
	NotAfter      *time.Time `yaml:"not_after,omitempty"`
	CertPEM       string     `yaml:"cert_pem,omitempty"`
	KeyPEM        string     `yaml:"key_pem,omitempty"`
	PEMOmitted    bool       `yaml:"pem_omitted,omitempty"`
}

// Host is one nginx host of kind proxy, redirect, dead or stream, and in YAML v2 also site (Site), app (App) and
// status. Enabled absent means true. ProxyProfiles absent means all enabled profiles, an empty list none.
// SecurityHeaders (none, basic or strict; proxy, site and app hosts) absent keeps the stored preset; CrowdSecAppSec
// absent keeps the stored value too, and so does Limits (the DoS limits; inside it an absent limit inherits), and so do
// BlockResponse and LimitResponse (kind inherit resets them; YAML v2 only, sites by name).
// SnippetOmitted:
// the export left out the snippets (server and location snippets); the import then keeps the stored ones.
type Host struct {
	Name            string          `yaml:"name"`
	Kind            string          `yaml:"kind"`
	Enabled         *bool           `yaml:"enabled,omitempty"`
	Domains         []string        `yaml:"domains,omitempty"`
	Proxy           *ProxyConfig    `yaml:"proxy,omitempty"`
	Redirect        *RedirectConfig `yaml:"redirect,omitempty"`
	Stream          *StreamConfig   `yaml:"stream,omitempty"`
	Site            *SiteRef        `yaml:"site,omitempty"`
	App             *AppRef         `yaml:"app,omitempty"`
	Honeypot        *HoneypotRef    `yaml:"honeypot,omitempty"`
	AccessList      string          `yaml:"access_list,omitempty"`
	Network         NetworkPolicy   `yaml:"network"`
	ProxyProfiles   *[]string       `yaml:"proxy_profiles,omitempty"`
	Certificate     string          `yaml:"certificate,omitempty"`
	TLS             TLSOptions      `yaml:"tls,omitempty"`
	Privacy         string          `yaml:"privacy,omitempty"`
	DeployEndpoint  bool            `yaml:"deploy_endpoint,omitempty"`
	SecurityHeaders *string         `yaml:"security_headers,omitempty"`
	CrowdSecAppSec  *bool           `yaml:"crowdsec_appsec,omitempty"`
	Limits          *HostLimits     `yaml:"limits,omitempty"`
	BlockResponse   *ResponseRef    `yaml:"block_response,omitempty"`
	LimitResponse   *ResponseRef    `yaml:"limit_response,omitempty"`
	Snippet         string          `yaml:"snippet,omitempty"`
	SnippetOmitted  bool            `yaml:"snippet_omitted,omitempty"`
}

// HostLimits are the DoS limits of a proxy, site or app host (the REST field limits); an absent limit inherits.
type HostLimits struct {
	Rate                *LimitSetting `yaml:"rate,omitempty"`
	UpstreamConcurrency *LimitSetting `yaml:"upstream_concurrency,omitempty"`
	ConnPerAddress      *LimitSetting `yaml:"conn_per_address,omitempty"`
}

// LimitSetting is one DoS limit: mode inherit, off or own (with value, and burst for the rate).
type LimitSetting struct {
	Mode  string `yaml:"mode"`
	Value int    `yaml:"value,omitempty"`
	Burst int    `yaml:"burst,omitempty"`
}

// exportLimits returns the document form of l; nil when every limit inherits (written only when set, so documents of
// hosts without limits stay as before).
func exportLimits(l hosts.HostLimits) *HostLimits {
	if l.IsZero() {
		return nil
	}
	one := func(s hosts.LimitSetting) *LimitSetting {
		if s.IsInherit() {
			return nil
		}
		return &LimitSetting{Mode: s.Mode, Value: s.Value, Burst: s.Burst}
	}
	return &HostLimits{Rate: one(l.Rate), UpstreamConcurrency: one(l.UpstreamConcurrency), ConnPerAddress: one(l.ConnPerAddress)}
}

// model returns the stored form of the limits (inherit is "").
func (l HostLimits) model() hosts.HostLimits {
	one := func(s *LimitSetting) hosts.LimitSetting {
		if s == nil {
			return hosts.LimitSetting{}
		}
		m := hosts.LimitSetting{Mode: s.Mode, Value: s.Value, Burst: s.Burst}
		if m.Mode == hosts.LimitInherit {
			m.Mode = ""
		}
		return m
	}
	return hosts.HostLimits{Rate: one(l.Rate), UpstreamConcurrency: one(l.UpstreamConcurrency), ConnPerAddress: one(l.ConnPerAddress)}
}

// ProxyConfig forwards requests to an upstream.
type ProxyConfig struct {
	Scheme        string     `yaml:"scheme"`
	ForwardHost   string     `yaml:"forward_host"`
	ForwardPort   int        `yaml:"forward_port"`
	Websockets    bool       `yaml:"websockets,omitempty"`
	BlockExploits bool       `yaml:"block_exploits,omitempty"`
	Caching       bool       `yaml:"caching,omitempty"`
	Locations     []Location `yaml:"locations,omitempty"`
}

// Location overrides the upstream or adds a snippet for one path.
type Location struct {
	Path        string `yaml:"path"`
	Scheme      string `yaml:"scheme,omitempty"`
	ForwardHost string `yaml:"forward_host,omitempty"`
	ForwardPort int    `yaml:"forward_port,omitempty"`
	Snippet     string `yaml:"snippet,omitempty"`
}

// RedirectConfig redirects to Domain.
type RedirectConfig struct {
	Scheme       string `yaml:"scheme"`
	Domain       string `yaml:"domain"`
	Code         int    `yaml:"code"`
	PreservePath bool   `yaml:"preserve_path,omitempty"`
}

// StreamConfig forwards a TCP/UDP port.
type StreamConfig struct {
	Port        int    `yaml:"port"`
	Protocol    string `yaml:"protocol"`
	ForwardHost string `yaml:"forward_host"`
	ForwardPort int    `yaml:"forward_port"`
}

// NetworkPolicy says who may reach a host. Networks are network names.
type NetworkPolicy struct {
	Mode     string   `yaml:"mode"`
	Networks []string `yaml:"networks,omitempty"`
	CIDRs    []string `yaml:"cidrs,omitempty"`
	Deny     string   `yaml:"deny,omitempty"`
}

// TLSOptions are the HTTPS settings of a host.
type TLSOptions struct {
	ForceHTTPS     bool `yaml:"force_https,omitempty"`
	HTTP2          bool `yaml:"http2,omitempty"`
	HSTS           bool `yaml:"hsts,omitempty"`
	HSTSSubdomains bool `yaml:"hsts_subdomains,omitempty"`
}

// Marshal writes the document as YAML with two-space indentation.
func Marshal(d Doc) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParseError is a document Parse rejects. Line is 1-based, 0 when unknown.
type ParseError struct {
	Line int
	Msg  string
}

func (e *ParseError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

var lineRe = regexp.MustCompile(`^(?:yaml: )?line (\d+): (.*)$`)

// maxKeys bounds the keys of one mapping (the largest is a DNS provider's values, at most 16 today). It also bounds
// the duplicate-key check of yaml.v3, which compares every key of a mapping with every other one.
const maxKeys = 64

// Parse reads one document of at most MaxBytes: exactly one YAML document, apiVersion npme/v1 or npme/v2, kind
// Config and only known fields (a struct with an inline map takes any other key; the REST operation checks them). A
// v1 document with a v2 section is refused. Every error is a *ParseError; its text can quote document values (also secrets), so callers must
// never log or audit it.
//
// Hostile input stays linear: the size of the node tree is estimated before anything is parsed
// (lockfile.YAMLCost), the tree is walked once by hand (no aliases, anchors or merge keys, no duplicate keys, at
// most maxKeys keys per mapping, only known fields), and only then decoded.
func Parse(b []byte) (Doc, error) {
	if len(b) > MaxBytes {
		return Doc{}, &ParseError{Msg: "the document is larger than 4 MiB"}
	}
	if lockfile.YAMLCost(b, lockfile.MaxYAMLCost) > lockfile.MaxYAMLCost {
		return Doc{}, &ParseError{Msg: "the document has too many YAML entries"}
	}
	// decoding into a yaml.Node checks no keys and expands no aliases
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return Doc{}, &ParseError{Msg: "the document is empty"}
		}
		return Doc{}, yamlError(err)
	}
	var next yaml.Node
	if err := dec.Decode(&next); err == nil {
		return Doc{}, &ParseError{Line: next.Line, Msg: "more than one YAML document: send exactly one"}
	} else if !errors.Is(err, io.EOF) {
		return Doc{}, yamlError(err)
	}
	if err := checkHeader(&root); err != nil {
		return Doc{}, err
	}
	c := checker{fields: map[reflect.Type]map[string]reflect.Type{}, open: map[reflect.Type]reflect.Type{}}
	if err := c.walk(root.Content[0], reflect.TypeFor[Doc]()); err != nil {
		return Doc{}, err
	}
	var d Doc
	if err := root.Decode(&d); err != nil {
		return Doc{}, yamlError(err)
	}
	return d, nil
}

// checker walks a node tree once, alongside the Go type it decodes into.
type checker struct {
	nodes  int
	fields map[reflect.Type]map[string]reflect.Type // struct type → yaml field name → field type
	open   map[reflect.Type]reflect.Type            // struct type with an inline map → the map's value type
}

var timeType = reflect.TypeFor[time.Time]()

// walk refuses aliases, anchors, merge keys, non-scalar keys, duplicate keys, mappings with more than maxKeys keys
// and unknown fields of structs (a struct with an inline map takes any other key with the map's value type). t is the type n decodes into (nil = not known, only the generic checks).
func (c *checker) walk(n *yaml.Node, t reflect.Type) error {
	if c.nodes++; c.nodes > lockfile.MaxYAMLCost {
		return &ParseError{Line: n.Line, Msg: "the document has too many YAML entries"}
	}
	switch {
	case n.Kind == yaml.AliasNode:
		return &ParseError{Line: n.Line, Msg: "aliases (*name) are not supported"}
	case n.Anchor != "":
		return &ParseError{Line: n.Line, Msg: "anchors (&name) are not supported"}
	}
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == timeType {
		t = nil
	}
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		var elem reflect.Type
		if t != nil && t.Kind() == reflect.Slice {
			elem = t.Elem()
		}
		for _, x := range n.Content {
			if err := c.walk(x, elem); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		if len(n.Content)/2 > maxKeys {
			return &ParseError{Line: n.Line, Msg: fmt.Sprintf("a mapping has more than %d keys", maxKeys)}
		}
		var fields map[string]reflect.Type
		var elem, open reflect.Type
		inline := false
		if t != nil && t.Kind() == reflect.Struct {
			fields = c.fieldsOf(t)
			open, inline = c.open[t]
		} else if t != nil && t.Kind() == reflect.Map {
			elem = t.Elem()
		}
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if err := c.walk(k, nil); err != nil {
				return err
			}
			switch {
			case k.Kind != yaml.ScalarNode:
				return &ParseError{Line: k.Line, Msg: "mapping keys must be plain text"}
			case k.Tag == "!!merge":
				return &ParseError{Line: k.Line, Msg: "merge keys (<<) are not supported"}
			case seen[k.Value]:
				return &ParseError{Line: k.Line, Msg: "duplicate key " + quote(k.Value)}
			}
			seen[k.Value] = true
			vt := elem
			if fields != nil {
				ft, ok := fields[k.Value]
				switch {
				case ok:
					vt = ft
				case inline:
					vt = open
				default:
					return &ParseError{Line: k.Line, Msg: "unknown field " + quote(k.Value)}
				}
			}
			if err := c.walk(v, vt); err != nil {
				return err
			}
		}
	}
	return nil
}

// fieldsOf maps the yaml names of the fields of struct type t to their types. An inline map field (`yaml:",inline"`)
// is recorded in c.open.
func (c *checker) fieldsOf(t reflect.Type) map[string]reflect.Type {
	if f, ok := c.fields[t]; ok {
		return f
	}
	f := map[string]reflect.Type{}
	for sf := range t.Fields() {
		name, opts, _ := strings.Cut(sf.Tag.Get("yaml"), ",")
		if sf.IsExported() && name == "" && opts == "inline" && sf.Type.Kind() == reflect.Map {
			c.open[t] = sf.Type.Elem()
			continue
		}
		if sf.IsExported() && name != "" && name != "-" {
			f[name] = sf.Type
		}
	}
	c.fields[t] = f
	return f
}

// quote quotes s for a message, cut to 64 characters.
func quote(s string) string {
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64]) + "…"
	}
	return strconv.Quote(s)
}

// v2Sections are the top-level keys a document needs apiVersion npme/v2 for.
var v2Sections = []string{"sites", "apps", "git_sources", "notifications", "uptime", "segments", "settings"}

// checkHeader checks apiVersion and kind before the fields are decoded, so a document of another version gets a
// version error instead of unknown-field errors. A v1 document with a v2 section is refused.
func checkHeader(root *yaml.Node) error {
	both := APIVersionV1 + " or " + APIVersion
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return &ParseError{Line: root.Line, Msg: "the document must be a mapping with apiVersion: " + APIVersion + " and kind: " + KindConfig}
	}
	m := root.Content[0]
	value := func(key string) *yaml.Node {
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == key {
				return m.Content[i+1]
			}
		}
		return nil
	}
	want := map[string]string{"apiVersion": both, "kind": KindConfig}
	for _, key := range []string{"apiVersion", "kind"} {
		val := value(key)
		if val == nil {
			return &ParseError{Line: m.Line, Msg: fmt.Sprintf("%s is missing: it must be %s", key, want[key])}
		}
		ok := val.Kind == yaml.ScalarNode && val.Value == KindConfig
		if key == "apiVersion" {
			ok = val.Kind == yaml.ScalarNode && (val.Value == APIVersion || val.Value == APIVersionV1)
		}
		if !ok {
			return &ParseError{Line: val.Line, Msg: fmt.Sprintf("%s must be %s", key, want[key])}
		}
	}
	if value("apiVersion").Value == APIVersionV1 {
		for i := 0; i+1 < len(m.Content); i += 2 {
			if k := m.Content[i]; slices.Contains(v2Sections, k.Value) {
				return &ParseError{Line: k.Line, Msg: "section " + k.Value + " needs apiVersion " + APIVersion}
			}
		}
	}
	return nil
}

// yamlError turns an error of the YAML package into a *ParseError with the line of the first problem.
func yamlError(err error) error {
	msg, more := err.Error(), 0
	var te *yaml.TypeError
	if errors.As(err, &te) && len(te.Errors) > 0 {
		msg, more = te.Errors[0], len(te.Errors)-1
	}
	pe := &ParseError{Msg: strings.TrimPrefix(msg, "yaml: ")}
	if m := lineRe.FindStringSubmatch(pe.Msg); m != nil {
		pe.Line, _ = strconv.Atoi(m[1])
		pe.Msg = m[2]
	}
	if more > 0 {
		pe.Msg += " (and " + strconv.Itoa(more) + " more problems)"
	}
	return pe
}
