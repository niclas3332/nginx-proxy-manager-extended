package notify

import (
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

type FieldKind string

const (
	KindText     FieldKind = "text"
	KindNumber   FieldKind = "number"
	KindSelect   FieldKind = "select"
	KindTextarea FieldKind = "textarea"
	KindEmails   FieldKind = "emails"
)

const defaultFieldMaxLen = 2048

// Field is one input of a channel type. Secret fields live in Channel.Secrets, all others in Channel.Config.
type Field struct {
	Name, Label, Help string
	Kind              FieldKind
	Secret, Required  bool
	Default           string
	Options           []string // select only
	MaxLen            int      // 0 = 2048
}

// MaxLength is the maximum length of a value in characters.
func (f Field) MaxLength() int {
	if f.MaxLen == 0 {
		return defaultFieldMaxLen
	}
	return f.MaxLen
}

type ChannelType struct {
	ID, Name, Description string
	Fields                []Field
	// Subscriptions: true for webpush (browsers subscribe instead of fields)
	Subscriptions bool
}

var channelTypes = []ChannelType{
	{ID: "smtp", Name: "E-mail (SMTP)", Description: "Sends a plain-text e-mail through your SMTP server.", Fields: []Field{
		{Name: "host", Label: "SMTP server", Kind: KindText, Required: true, MaxLen: 253},
		{Name: "port", Label: "Port", Kind: KindNumber, Required: true, Default: "587"},
		{Name: "security", Label: "Encryption", Kind: KindSelect, Required: true, Default: "starttls", Options: []string{"starttls", "tls", "none"},
			Help: "'none' sends everything unencrypted and cannot be combined with a username."},
		{Name: "username", Label: "Username", Kind: KindText, MaxLen: 256},
		{Name: "password", Label: "Password", Kind: KindText, Secret: true, MaxLen: 512},
		{Name: "from", Label: "Sender address", Kind: KindText, Required: true, MaxLen: 320},
		{Name: "to", Label: "Recipients", Kind: KindEmails, Required: true, Help: "Comma-separated, 1 to 10 addresses.", MaxLen: 1000},
	}},
	{ID: "pushover", Name: "Pushover", Description: "Sends a push message through Pushover.", Fields: []Field{
		{Name: "user_key", Label: "User key", Kind: KindText, Secret: true, Required: true, MaxLen: 128},
		{Name: "app_token", Label: "API token", Kind: KindText, Secret: true, Required: true, MaxLen: 128},
		{Name: "device", Label: "Device", Kind: KindText, MaxLen: 64, Help: "Leave empty for all devices."},
	}},
	{ID: "webpush", Name: "Browser push", Description: "Sends a push notification to browsers that subscribed on your admin domain.", Subscriptions: true},
	{ID: "webhook", Name: "Webhook", Description: "Sends an HTTP POST to a URL (JSON, Discord, Slack or your own template).", Fields: []Field{
		{Name: "format", Label: "Format", Kind: KindSelect, Required: true, Default: "json", Options: []string{"json", "discord", "slack", "custom"}},
		{Name: "url", Label: "URL", Kind: KindText, Secret: true, Required: true, Help: "Treated as a secret because it often contains a token."},
		{Name: "template", Label: "Template", Kind: KindTextarea, MaxLen: maxTemplateSource, Help: "Required for the custom format; ignored otherwise."},
		{Name: "content_type", Label: "Content type", Kind: KindSelect, Default: "application/json", Options: []string{"application/json", "text/plain"}, Help: "Custom format only."},
		{Name: "header_name", Label: "Extra header name", Kind: KindText, MaxLen: 128},
		{Name: "header_value", Label: "Extra header value", Kind: KindText, Secret: true, MaxLen: 1024},
	}},
	{ID: "ntfy", Name: "ntfy", Description: "Publishes to an ntfy topic.", Fields: []Field{
		{Name: "server_url", Label: "Server", Kind: KindText, Required: true, Default: "https://ntfy.sh"},
		{Name: "topic", Label: "Topic", Kind: KindText, Secret: true, Required: true, MaxLen: 64, Help: "Letters, digits, _ and -. Anyone who knows the topic can read it."},
		{Name: "token", Label: "Access token", Kind: KindText, Secret: true, MaxLen: 256},
	}},
	{ID: "gotify", Name: "Gotify", Description: "Sends a message to your Gotify server.", Fields: []Field{
		{Name: "server_url", Label: "Server", Kind: KindText, Required: true},
		{Name: "app_token", Label: "Application token", Kind: KindText, Secret: true, Required: true, MaxLen: 256},
	}},
	{ID: "telegram", Name: "Telegram", Description: "Sends a message through a Telegram bot.", Fields: []Field{
		{Name: "bot_token", Label: "Bot token", Kind: KindText, Secret: true, Required: true, MaxLen: 128},
		{Name: "chat_id", Label: "Chat ID", Kind: KindText, Required: true, MaxLen: 64, Help: "A number or @channelname."},
	}},
}

// ChannelTypes returns the supported channel types in display order.
func ChannelTypes() []ChannelType {
	out := make([]ChannelType, len(channelTypes))
	for i, t := range channelTypes {
		t.Fields = append([]Field(nil), t.Fields...)
		out[i] = t
	}
	return out
}

func channelType(id string) (ChannelType, bool) {
	for _, t := range channelTypes {
		if t.ID == id {
			return t, true
		}
	}
	return ChannelType{}, false
}

var (
	ntfyTopicRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	telegramBotRe  = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)
	telegramChatRe = regexp.MustCompile(`^(-?[0-9]+|@[A-Za-z0-9_]{5,32})$`)
	headerNameRe   = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
	forbiddenHdr   = map[string]bool{"host": true, "content-length": true, "content-type": true, "transfer-encoding": true, "connection": true}
)

func invalid(field, format string, args ...any) error {
	return &hosts.ValidationError{Field: field, Reason: fmt.Sprintf(format, args...)}
}

// validateChannel normalizes config (trims, fills defaults) and checks keys, required fields, lengths and the
// per-type rules. Required secrets must be present, so callers merge stored secrets before calling it.
func validateChannel(c *Channel) error {
	t, ok := channelType(c.Type)
	if !ok {
		return invalid("type", "unknown channel type %q", c.Type)
	}
	cfg := map[string]string{}
	sec := map[string]string{}
	known := map[string]Field{}
	for _, f := range t.Fields {
		known[f.Name] = f
	}
	for k, v := range c.Config {
		f, ok := known[k]
		if !ok || f.Secret {
			return invalid("config."+k, "unknown field for %s", t.ID)
		}
		cfg[k] = v
	}
	for k, v := range c.Secrets {
		f, ok := known[k]
		if !ok || !f.Secret {
			return invalid("secrets."+k, "unknown secret field for %s", t.ID)
		}
		sec[k] = v
	}
	for _, f := range t.Fields {
		m, path := cfg, "config."+f.Name
		if f.Secret {
			m, path = sec, "secrets."+f.Name
		}
		v := m[f.Name]
		if f.Kind != KindTextarea {
			v = strings.TrimSpace(v)
		}
		if v == "" && !f.Secret {
			v = f.Default
		}
		if v == "" {
			if f.Required && !(t.ID == "webhook" && f.Name == "template") {
				return invalid(path, "is required")
			}
			delete(m, f.Name)
			continue
		}
		max := f.MaxLength()
		if len([]rune(v)) > max {
			return invalid(path, "is longer than %d characters", max)
		}
		if f.Kind != KindTextarea && strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return invalid(path, "must not contain control characters")
		}
		switch f.Kind {
		case KindNumber:
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 65535 {
				return invalid(path, "must be a number from 1 to 65535")
			}
			v = strconv.Itoa(n)
		case KindSelect:
			if !contains(f.Options, v) {
				return invalid(path, "must be one of %s", strings.Join(f.Options, ", "))
			}
		case KindEmails:
			list, err := parseAddresses(v)
			if err != nil {
				return invalid(path, "%s", err.Error())
			}
			v = strings.Join(list, ", ")
		}
		m[f.Name] = v
	}
	c.Config, c.Secrets = cfg, sec
	switch c.Type {
	case "smtp":
		return validateSMTP(c)
	case "webhook":
		return validateWebhook(c)
	case "ntfy":
		if err := validatePlainServerURL("config.server_url", c.Config["server_url"]); err != nil {
			return err
		}
		c.Config["server_url"] = strings.TrimRight(c.Config["server_url"], "/")
		if !ntfyTopicRe.MatchString(c.Secrets["topic"]) {
			return invalid("secrets.topic", "may only contain letters, digits, _ and -")
		}
	case "gotify":
		if err := validatePlainServerURL("config.server_url", c.Config["server_url"]); err != nil {
			return err
		}
		c.Config["server_url"] = strings.TrimRight(c.Config["server_url"], "/")
	case "telegram":
		if !telegramBotRe.MatchString(c.Secrets["bot_token"]) {
			return invalid("secrets.bot_token", "does not look like a Telegram bot token")
		}
		if !telegramChatRe.MatchString(c.Config["chat_id"]) {
			return invalid("config.chat_id", "must be a number or @channelname")
		}
	}
	return nil
}

func validateSMTP(c *Channel) error {
	h := c.Config["host"]
	if strings.ContainsAny(h, "/\\@?# \t") {
		return invalid("config.host", "must be a host name or IP address")
	}
	if c.Config["security"] == "none" && c.Config["username"] != "" {
		return invalid("config.security", "'none' cannot be used with a username (the password would travel unencrypted)")
	}
	if c.Secrets["password"] != "" && c.Config["username"] == "" {
		return invalid("config.username", "is required when a password is set")
	}
	if _, err := mail.ParseAddress(c.Config["from"]); err != nil {
		return invalid("config.from", "is not a valid e-mail address")
	}
	return nil
}

func validateWebhook(c *Channel) error {
	if err := validateServerURL("secrets.url", c.Secrets["url"]); err != nil {
		return err
	}
	format := c.Config["format"]
	if format == "custom" {
		if c.Config["template"] == "" {
			return invalid("config.template", "is required for the custom format")
		}
	} else {
		if c.Config["template"] != "" {
			return invalid("config.template", "can only be used with the custom format")
		}
		if ct := c.Config["content_type"]; ct != "" && ct != "application/json" {
			return invalid("config.content_type", "can only be changed with the custom format")
		}
		delete(c.Config, "content_type")
	}
	name, value := c.Config["header_name"], c.Secrets["header_value"]
	if (name == "") != (value == "") {
		return invalid("config.header_name", "header name and header value must be set together")
	}
	if name != "" {
		if !headerNameRe.MatchString(name) || forbiddenHdr[strings.ToLower(name)] {
			return invalid("config.header_name", "this header name is not allowed")
		}
	}
	return checkTemplate(*c)
}

func validateServerURL(field, s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return invalid(field, "must be an http:// or https:// URL")
	}
	return nil
}

// validatePlainServerURL is for non-secret server URLs (returned in plaintext): no userinfo, query or fragment.
func validatePlainServerURL(field, s string) error {
	if err := validateServerURL(field, s); err != nil {
		return err
	}
	u, _ := url.Parse(s)
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") {
		return invalid(field, "must not contain a user name, password, query or fragment")
	}
	return nil
}

func parseAddresses(s string) ([]string, error) {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		a, err := mail.ParseAddress(p)
		if err != nil || a.Address != p {
			return nil, fmt.Errorf("%q is not a valid e-mail address", p)
		}
		out = append(out, p)
	}
	if len(out) < 1 || len(out) > 10 {
		return nil, fmt.Errorf("needs 1 to 10 addresses")
	}
	return out, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// endpointOf is the destination that keeps stored secrets valid on update (Ruling 7). Types whose destination
// is fixed or secret return "".
func endpointOf(c Channel) string {
	switch c.Type {
	case "smtp":
		return c.Config["host"] + ":" + c.Config["port"] + ":" + c.Config["security"]
	case "ntfy", "gotify":
		return strings.TrimRight(strings.TrimSpace(c.Config["server_url"]), "/")
	}
	return ""
}
