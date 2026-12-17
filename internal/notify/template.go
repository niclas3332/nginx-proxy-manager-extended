package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/template"
	"text/template/parse"
)

type TemplateHost struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

// TemplateData is the fixed data model of webhook templates: plain values only.
type TemplateData struct {
	Type     string            `json:"type"`
	TypeName string            `json:"type_name"`
	Severity string            `json:"severity"`
	Title    string            `json:"title"`
	Message  string            `json:"message"`
	Time     string            `json:"time"`  // RFC 3339 UTC
	URL      string            `json:"url"`   // absolute or ""
	Color    int               `json:"color"` // Discord embed color
	Hosts    []TemplateHost    `json:"hosts"`
	Fields   map[string]string `json:"fields"`
	Version  string            `json:"version"`
	AdminURL string            `json:"admin_url"`
}

const (
	maxTemplateSource = 8 << 10
	maxTemplateOutput = 64 << 10

	colorCritical = 15026253
	colorWarning  = 16098596
	colorInfo     = 4088797
)

var ErrInvalidTemplate = errors.New("invalid template")

func invalidTemplate(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidTemplate, fmt.Sprintf(format, args...))
}

func jsonFunc(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func truncateFunc(n int, s string) string {
	r := []rune(s)
	if n < 0 || len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

var userFuncs = template.FuncMap{"json": jsonFunc, "truncate": truncateFunc}

// builtinFuncs add helpers that only the built-in templates may use (user templates cannot name them: the
// parse-tree walk allows only json and truncate, and they are not in the user FuncMap).
var builtinFuncs = template.FuncMap{
	"json":     jsonFunc,
	"truncate": truncateFunc,
	"concat":   func(s ...string) string { return strings.Join(s, "") },
	"hostnames": func(h []TemplateHost) string {
		names := make([]string, len(h))
		for i, x := range h {
			names[i] = x.Name
		}
		return strings.Join(names, ", ")
	},
}

// parseTemplate parses a user template. Besides the syntax it rejects more than one tree (define/block), any
// template call, and every function other than json and truncate (text/template builtins cannot be removed
// through a FuncMap, so the walk enforces it).
func parseTemplate(src string) (*template.Template, error) {
	if len(src) > maxTemplateSource {
		return nil, invalidTemplate("source is longer than %d KiB", maxTemplateSource>>10)
	}
	t, err := template.New("webhook").Funcs(userFuncs).Option("missingkey=zero").Parse(src)
	if err != nil {
		return nil, invalidTemplate("%s", err.Error())
	}
	if len(t.Templates()) > 1 {
		return nil, invalidTemplate("define and block are not allowed")
	}
	if t.Tree != nil {
		if err := walk(t.Tree.Root, 0); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// walk checks the tree; depth is the number of enclosing range loops (at most 2, so CPU stays bounded).
func walk(n parse.Node, depth int) error {
	switch n := n.(type) {
	case nil:
		return nil
	case *parse.ListNode:
		if n == nil {
			return nil
		}
		for _, c := range n.Nodes {
			if err := walk(c, depth); err != nil {
				return err
			}
		}
	case *parse.ActionNode:
		return walk(n.Pipe, depth)
	case *parse.PipeNode:
		if n == nil {
			return nil
		}
		for _, c := range n.Cmds {
			if err := walk(c, depth); err != nil {
				return err
			}
		}
	case *parse.CommandNode:
		for i, a := range n.Args {
			// the only integer literal allowed is the length argument of truncate (range <int> would burn CPU)
			if _, ok := a.(*parse.NumberNode); ok && i == 1 {
				if id, ok := n.Args[0].(*parse.IdentifierNode); ok && id.Ident == "truncate" {
					continue
				}
			}
			if err := walk(a, depth); err != nil {
				return err
			}
		}
	case *parse.IfNode:
		return walkBranch(&n.BranchNode, depth, 0)
	case *parse.RangeNode:
		if depth >= 2 {
			return invalidTemplate("range loops can be nested at most 2 levels deep")
		}
		return walkBranch(&n.BranchNode, depth, 1)
	case *parse.WithNode:
		return walkBranch(&n.BranchNode, depth, 0)
	case *parse.ChainNode:
		return walk(n.Node, depth)
	case *parse.TemplateNode:
		return invalidTemplate("template calls are not allowed")
	case *parse.NumberNode:
		return invalidTemplate("number literals are not allowed (except the length of truncate)")
	case *parse.IdentifierNode:
		if n.Ident != "json" && n.Ident != "truncate" {
			return invalidTemplate("function %q is not allowed (only json and truncate)", n.Ident)
		}
	}
	return nil
}

func walkBranch(b *parse.BranchNode, depth, inc int) error {
	if err := walk(b.Pipe, depth); err != nil {
		return err
	}
	if err := walk(b.List, depth+inc); err != nil {
		return err
	}
	return walk(b.ElseList, depth)
}

type limitedWriter struct {
	buf bytes.Buffer
}

var errOutputTooLarge = invalidTemplate("output is larger than %d KiB", maxTemplateOutput>>10)

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > maxTemplateOutput {
		return 0, errOutputTooLarge
	}
	return w.buf.Write(p)
}

func renderTemplate(t *template.Template, d TemplateData) ([]byte, error) {
	var w limitedWriter
	if err := t.Execute(&w, d); err != nil {
		if errors.Is(err, errOutputTooLarge) {
			return nil, errOutputTooLarge
		}
		return nil, invalidTemplate("%s", err.Error())
	}
	return w.buf.Bytes(), nil
}

const (
	tmplJSON    = `{{json .}}`
	tmplDiscord = `{"username":"npme","embeds":[{"title":{{json (truncate 256 .Title)}},"description":{{json (truncate 4000 .Message)}}` +
		`{{if .URL}},"url":{{json .URL}}{{end}},"color":{{.Color}},"timestamp":{{json .Time}}` +
		`{{if .Hosts}},"fields":[{"name":"Hosts","value":{{json (truncate 1024 (hostnames .Hosts))}}}]{{end}}}]}`
	tmplSlack = `{"text": {{if .URL}}{{json (concat "*" .Title "*\n" .Message "\n" .URL)}}{{else}}{{json (concat "*" .Title "*\n" .Message)}}{{end}}}`
)

// webhookTemplate returns the template and content type of a webhook channel: a built-in one by format, or
// config["template"] for custom.
func webhookTemplate(c Channel) (*template.Template, string, error) {
	const jsonType = "application/json"
	var src string
	switch f := c.Config["format"]; f {
	case "", "json":
		src = tmplJSON
	case "discord":
		src = tmplDiscord
	case "slack":
		src = tmplSlack
	case "custom":
		t, err := parseTemplate(c.Config["template"])
		if err != nil {
			return nil, "", err
		}
		ct := c.Config["content_type"]
		if ct == "" {
			ct = jsonType
		}
		return t, ct, nil
	default:
		return nil, "", invalidTemplate("unknown format %q", f)
	}
	t, err := template.New("builtin").Funcs(builtinFuncs).Option("missingkey=zero").Parse(src)
	if err != nil {
		return nil, "", err
	}
	return t, jsonType, nil
}

// checkTemplate parses the channel's template and renders the sample event; JSON content types must produce
// valid JSON.
func checkTemplate(c Channel) error {
	t, ct, err := webhookTemplate(c)
	if err != nil {
		return err
	}
	out, err := renderTemplate(t, sampleData())
	if err != nil {
		return err
	}
	if ct == "application/json" && !json.Valid(out) {
		return invalidTemplate("the output is not valid JSON")
	}
	return nil
}

func sampleData() TemplateData {
	return TemplateData{
		Type:     "cert.order_failed",
		TypeName: "Certificate order failed",
		Severity: "warning",
		Title:    "Certificate order failed: Shop",
		Message:  "The certificate for shop.example.test could not be ordered.",
		Time:     "2026-12-17T10:00:00Z",
		URL:      "https://npme.example.test/certificates/sample",
		Color:    colorWarning,
		Hosts:    []TemplateHost{{ID: "sample-host", Name: "Shop", Domains: []string{"shop.example.test"}}},
		Fields: map[string]string{
			"certificate_id": "sample", "certificate_name": "Shop", "domains": "shop.example.test",
			"error": "validation failed", "failures": "3", "next_attempt_at": "2026-12-17T11:00:00Z",
		},
		Version:  "1.0.0",
		AdminURL: "https://npme.example.test",
	}
}
