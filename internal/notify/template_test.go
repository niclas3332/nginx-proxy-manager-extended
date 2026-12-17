package notify

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

func webhook(cfg map[string]string) Channel {
	return Channel{Type: "webhook", Config: cfg, Secrets: map[string]string{"url": "https://hook.example.test/x"}}
}

func render(t *testing.T, c Channel, d TemplateData) []byte {
	t.Helper()
	tmpl, _, err := webhookTemplate(c)
	if err != nil {
		t.Fatal(err)
	}
	out, err := renderTemplate(tmpl, d)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTemplates(t *testing.T) {
	d := sampleData()
	for _, f := range []string{"json", "discord", "slack"} {
		out := render(t, webhook(map[string]string{"format": f}), d)
		if !json.Valid(out) {
			t.Errorf("%s: invalid JSON: %s", f, out)
		}
	}
	var dc struct {
		Embeds []struct {
			Title  string
			Color  int
			Fields []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(render(t, webhook(map[string]string{"format": "discord"}), d), &dc); err != nil {
		t.Fatal(err)
	}
	if e := dc.Embeds[0]; e.Title != d.Title || e.Color != 16098596 || e.Fields[0].Value != "Shop" {
		t.Errorf("discord embed = %+v", e)
	}
	d.Title = "say \"hi\"\nnow"
	d.URL = ""
	for _, f := range []string{"discord", "slack"} {
		if out := render(t, webhook(map[string]string{"format": f}), d); !json.Valid(out) {
			t.Errorf("%s with quotes: invalid JSON: %s", f, out)
		}
	}

	custom := webhook(map[string]string{"format": "custom", "template": `{"t": {{json .Title}}, "h": "{{range .Hosts}}{{.Name}}{{end}}"}`})
	if got := string(render(t, custom, sampleData())); got != `{"t": "Certificate order failed: Shop", "h": "Shop"}` {
		t.Errorf("custom = %s", got)
	}

	for name, src := range map[string]string{
		"define":    `{{define "a"}}{{template "a"}}{{end}}{{template "a"}}`,
		"block":     `{{block "b" .}}x{{end}}`,
		"printf":    `{{printf "%s" .Title}}`,
		"too long":  strings.Repeat("x", 9<<10),
		"range int": `{{range 100000000}}{{end}}`,
		"3 ranges":  `{{range .Hosts}}{{range .Domains}}{{range $.Hosts}}{{end}}{{end}}{{end}}`,
	} {
		if _, err := parseTemplate(src); !errors.Is(err, ErrInvalidTemplate) {
			t.Errorf("%s: err = %v, want ErrInvalidTemplate", name, err)
		}
	}
	if _, err := parseTemplate(`{{range $i := .Hosts}}{{end}}`); err != nil {
		t.Errorf("variables: %v", err)
	}
	for _, src := range []string{`{{range .Hosts}}{{range .Domains}}{{.}}{{end}}{{end}}`, `{{truncate 10 .Title}}`, `{{.Title | truncate 10}}`} {
		if _, err := parseTemplate(src); err != nil {
			t.Errorf("%s: %v", src, err)
		}
	}
	bad := webhook(map[string]string{"format": "custom", "template": `{{printf "x"}}`})
	if err := validateChannel(&bad); !errors.Is(err, ErrInvalidTemplate) {
		t.Errorf("bad custom template: err = %v", err)
	}
	good := webhook(map[string]string{"format": "custom", "template": `{"t": {{json .Title}}}`})
	if err := validateChannel(&good); err != nil {
		t.Errorf("valid custom webhook: %v", err)
	}
	nt := Channel{Type: "ntfy", Config: map[string]string{"server_url": "https://ntfy.example.test/?a=1"}, Secrets: map[string]string{"topic": "t"}}
	if err := validateChannel(&nt); !errors.Is(err, hosts.ErrInvalid) {
		t.Errorf("ntfy server_url: err = %v", err)
	}
	for _, u := range []string{"https://user:pw@gotify.example.test", "https://gotify.example.test/?a=1", "https://gotify.example.test/#x"} {
		g := Channel{Type: "gotify", Config: map[string]string{"server_url": u}, Secrets: map[string]string{"app_token": "t"}}
		if err := validateChannel(&g); !errors.Is(err, hosts.ErrInvalid) {
			t.Errorf("server_url %s: err = %v", u, err)
		}
	}

	for name, c := range map[string]Channel{
		"unknown field": webhook(map[string]string{"format": "custom", "template": `{{.Nope}}`}),
		"not json":      webhook(map[string]string{"format": "custom", "template": `{{range .Hosts}}{{.Name}}{{end}}`, "content_type": "application/json"}),
	} {
		if err := checkTemplate(c); !errors.Is(err, ErrInvalidTemplate) {
			t.Errorf("%s: err = %v, want ErrInvalidTemplate", name, err)
		}
	}
	if err := checkTemplate(webhook(map[string]string{"format": "custom", "template": `{"u": {{json .Fields.username}}}`})); err != nil {
		t.Errorf("missing map key: %v", err)
	}

	tmpl, err := parseTemplate(`{{range .Hosts}}{{.Name}}{{end}}`)
	if err != nil {
		t.Fatal(err)
	}
	big := TemplateData{Hosts: make([]TemplateHost, 70000)}
	for i := range big.Hosts {
		big.Hosts[i].Name = "x"
	}
	if _, err := renderTemplate(tmpl, big); err == nil {
		t.Error("output above 64 KiB was accepted")
	}

	smtp := func(cfg map[string]string) Channel {
		base := map[string]string{"host": "mail.example.test", "from": "npme@example.test", "to": "a@example.test"}
		for k, v := range cfg {
			base[k] = v
		}
		return Channel{Type: "smtp", Config: base}
	}
	for name, c := range map[string]Channel{
		"webhook without url": {Type: "webhook"},
		"forbidden header":    {Type: "webhook", Config: map[string]string{"header_name": "Host"}, Secrets: map[string]string{"url": "https://hook.example.test", "header_value": "x"}},
		"smtp none+username":  smtp(map[string]string{"security": "none", "username": "u"}),
		"telegram chat id":    {Type: "telegram", Config: map[string]string{"chat_id": "abc"}, Secrets: map[string]string{"bot_token": "123:abc"}},
		"unknown key":         {Type: "ntfy", Config: map[string]string{"foo": "x"}, Secrets: map[string]string{"topic": "t"}},
	} {
		if err := validateChannel(&c); !errors.Is(err, hosts.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	n := Channel{Type: "ntfy", Secrets: map[string]string{"topic": "alerts"}}
	if err := validateChannel(&n); err != nil || n.Config["server_url"] != "https://ntfy.sh" {
		t.Errorf("ntfy default: err=%v config=%v", err, n.Config)
	}
	s := smtp(nil)
	if err := validateChannel(&s); err != nil || s.Config["port"] != "587" || s.Config["security"] != "starttls" {
		t.Errorf("smtp defaults: err=%v config=%v", err, s.Config)
	}
}
