package configdoc

// YAML v2 sections. Every entry has typed name and reference fields; the other fields are the body of the REST
// create/update operation of the object, kept as they are in Body (`yaml:",inline"`). Parse accepts any key there;
// the REST operation refuses unknown fields in the pre-flight (dry run). An export never holds a secret of these
// sections, also not with secrets=true; a document may carry one typed in by hand (for example `secrets` of a
// channel, `token` of a git or release source, `value` of a secret app variable, `key` of crowdsec or
// `client_secret` of oidc in settings): it is sent to the REST operation as it is.

// Site is a static site: the body of update-site plus its GitHub release source (body of put-site-release-source).
type Site struct {
	Name          string         `yaml:"name"`
	ReleaseSource map[string]any `yaml:"release_source,omitempty"`
	Body          map[string]any `yaml:",inline"`
}

// App is a Node.js or PHP app: the body of update-app plus its environment.
type App struct {
	Name string         `yaml:"name"`
	Env  []AppEnv       `yaml:"env,omitempty"`
	Body map[string]any `yaml:",inline"`
}

// AppEnv is one environment variable of an app. Value is never exported for a secret variable; absent keeps the
// stored value.
type AppEnv struct {
	Name    string  `yaml:"name"`
	Value   *string `yaml:"value,omitempty"`
	Secret  bool    `yaml:"secret,omitempty"`
	Preview bool    `yaml:"preview,omitempty"`
}

// GitSource connects a site or app (one source per target) to a repository: the body of update-git-source.
type GitSource struct {
	Target GitTarget      `yaml:"target"`
	Body   map[string]any `yaml:",inline"`
}

// GitTarget names the site or app of a git source.
type GitTarget struct {
	Kind string `yaml:"kind"` // site or app
	Name string `yaml:"name"`
}

// Notifications are the notification channels and rules.
type Notifications struct {
	Channels []Channel `yaml:"channels,omitempty"`
	Rules    []Rule    `yaml:"rules,omitempty"`
}

// Channel is a notification channel: the body of update-notification-channel.
type Channel struct {
	Name string         `yaml:"name"`
	Body map[string]any `yaml:",inline"`
}

// Rule is a notification rule: the body of update-notification-rule with channel and host names instead of IDs.
// Like a body field, a reference field the document leaves out (nil) keeps the stored references; an empty list
// clears them. The export always writes both.
type Rule struct {
	Name     string         `yaml:"name"`
	Channels *[]string      `yaml:"channels,omitempty"`
	Hosts    *[]string      `yaml:"hosts,omitempty"`
	Body     map[string]any `yaml:",inline"`
}

// Uptime are the uptime monitors and status pages.
type Uptime struct {
	Monitors    []Monitor    `yaml:"monitors,omitempty"`
	StatusPages []StatusPage `yaml:"status_pages,omitempty"`
}

// Monitor is an uptime monitor: the body of update-uptime-monitor. Host is the name of its host ("": none; left out
// (nil): the stored host stays); Managed (http, tcp or passive) marks a monitor npme manages for its host (a default
// check), which is matched by host and managed, never by name. HostKey (HostKey: kind and domains, or port and
// protocol of a stream) is written when more than one host has the name Host; the import then picks the host with
// that key.
type Monitor struct {
	Name    string         `yaml:"name"`
	Host    *string        `yaml:"host,omitempty"`
	HostKey string         `yaml:"host_key,omitempty"`
	Managed string         `yaml:"managed,omitempty"`
	Body    map[string]any `yaml:",inline"`
}

// StatusPage is a public status page: the body of update-status-page with the status host and its monitors. Host ""
// is none; Host or Monitors left out (nil) keep the stored value, an empty Monitors list clears them. The export
// always writes both.
type StatusPage struct {
	Name     string               `yaml:"name"`
	Host     *string              `yaml:"host,omitempty"`
	HostKey  string               `yaml:"host_key,omitempty"` // see Monitor
	Monitors *[]StatusPageMonitor `yaml:"monitors,omitempty"`
	Body     map[string]any       `yaml:",inline"`
}

// StatusPageMonitor is one monitor of a status page: a monitor of your own by Monitor (its name), or a default check
// by Host and Managed (http, tcp or passive). A default check that does not exist yet (npme creates it after its
// host) is left out of the page with the warning managed_monitor_later. HostKey tells apart hosts with the same name
// (see Monitor). With Instance (the name of another instance of the fleet) Monitor names a monitor on that instance:
// the fleet controller resolves both at its next status sync (warning remote_monitor_later); outside a fleet the
// page is blocked.
type StatusPageMonitor struct {
	Instance string `yaml:"instance,omitempty"`
	Monitor  string `yaml:"monitor,omitempty"`
	Host     string `yaml:"host,omitempty"`
	HostKey  string `yaml:"host_key,omitempty"`
	Managed  string `yaml:"managed,omitempty"`
	Label    string `yaml:"label,omitempty"`
}

// SiteRef is the site config of a host of kind site (the hosting section fills it).
type SiteRef struct {
	Site        string `yaml:"site"`
	SPA         bool   `yaml:"spa,omitempty"`
	CacheAssets bool   `yaml:"cache_assets"`
	Previews    bool   `yaml:"previews,omitempty"`
}

// AppRef is the app config of a host of kind app (the hosting section fills it).
type AppRef struct {
	App        string `yaml:"app"`
	Websockets bool   `yaml:"websockets"`
	Previews   bool   `yaml:"previews,omitempty"`
}

// HoneypotRef is the config of a host of kind honeypot: its answer and how long a request bans (the REST field
// honeypot).
type HoneypotRef struct {
	Response string `yaml:"response"`
	Ban      string `yaml:"ban"`
	// Status and Site (by name): response site only
	Status int    `yaml:"status,omitempty"`
	Site   string `yaml:"site,omitempty"`
}

// ResponseRef is a host's own answer to blocked addresses or limited requests (the REST fields block_response and
// limit_response): kind inherit, close, status (status, body) or site (status, the site by name).
type ResponseRef struct {
	Kind   string `yaml:"kind"`
	Status int    `yaml:"status,omitempty"`
	Body   string `yaml:"body,omitempty"`
	Site   string `yaml:"site,omitempty"`
}

// HasV1 reports whether d has YAML v1 content (networks, proxy profiles, access lists, DNS credentials,
// certificates, hosts): the proxy engine stage runs only then.
func (d Doc) HasV1() bool {
	return len(d.Networks)+len(d.ProxyProfiles)+len(d.AccessLists)+len(d.DNSCredentials)+len(d.Certificates)+len(d.Hosts) > 0
}
