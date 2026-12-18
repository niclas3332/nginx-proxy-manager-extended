package configdoc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// REST runs REST operations of npme in process, as the caller of the export or import (the MCP pattern): every
// object is validated, written and audited by its own handler. params fills the path parameters of op, the rest
// goes into the query (for example dry_run). body is encoded as JSON (nil: no body); out (nil: ignored) receives the
// JSON answer. A problem answer is a *RESTError; a dry run of an operation without dry_run is ErrNoDryRun.
type REST interface {
	Call(ctx context.Context, op string, params map[string]string, body, out any) error
	// BodyFields returns the top-level fields of the request body of op and which of them are write-only (never
	// returned by a GET). An unknown op or an op without body returns nil.
	BodyFields(op string) (fields []string, writeOnly map[string]bool)
}

// RESTError is a problem answer of a REST operation.
type RESTError struct {
	Status       int
	Code, Detail string
}

func (e *RESTError) Error() string { return fmt.Sprintf("HTTP %d %s: %s", e.Status, e.Code, e.Detail) }

// ErrNoDryRun is returned by REST.Call for a dry run of an operation that has no dry_run parameter (it is never
// called).
var ErrNoDryRun = errors.New("config import: the operation has no dry run")

// secretFields are body fields that hold a secret but are not marked write-only in the OpenAPI document. They are
// never exported, like the write-only ones.
var secretFields = map[string][]string{
	"update-crowdsec-settings":    {"key"},
	"update-oidc-settings":        {"client_secret"},
	"create-notification-channel": {"secrets"},
	"update-notification-channel": {"secrets"},
}

// secret reports whether field of op's body holds a secret.
func secret(r REST, op, field string) bool {
	_, wo := r.BodyFields(op)
	return wo[field] || slices.Contains(secretFields[op], field)
}

// strip reduces obj (a GET answer) to the body fields of updateOp without secrets.
func strip(r REST, updateOp string, obj map[string]any) map[string]any {
	fields, _ := r.BodyFields(updateOp)
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		if v, ok := obj[f]; ok && !secret(r, updateOp, f) {
			out[f] = v
		}
	}
	return out
}

// Merge returns current overlaid with the fields of doc: a field the document leaves out keeps its stored value.
func Merge(current, doc map[string]any) map[string]any {
	out := maps.Clone(current)
	if out == nil {
		out = map[string]any{}
	}
	maps.Copy(out, doc)
	return out
}

// canonical is the JSON text of v after a JSON round trip (sorted keys, numbers as float64), so YAML and JSON
// values compare equal.
func canonical(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%#v", v)
	}
	var x any
	if json.Unmarshal(b, &x) != nil {
		return string(b)
	}
	b, _ = json.Marshal(x)
	return string(b)
}

// Names maps names to IDs and back for hosts, sites, apps, uptime monitors of your own (default checks are matched by
// host and managed, never by name), status pages and notification channels (item kinds), plus the objects the
// document creates (pending: they get an ID during the import) and the document objects that are blocked in this
// import.
type Names struct {
	ids     map[string]map[string][]string // kind → name → IDs
	names   map[string]map[string]string   // kind → ID → name
	pending map[string]map[string]bool     // kind → name of a new object of the document
	blocked map[string]map[string]bool     // kind → name of a blocked object of the document
	// hostKeys and hostsByKey hold the natural key of each stored host (HostKey): it tells apart hosts with the same
	// name (default checks of uptime monitors and status pages then name their host by name plus host_key)
	hostKeys   map[string]string   // host ID → natural key
	hostsByKey map[string][]string // natural key → host IDs
}

// HostKey is the natural key of a host as default checks name it in the document when the host's name is not unique:
// "<kind>/<domains sorted, comma-separated>", for streams "stream/<port>/<protocol>".
func HostKey(kind string, domains []string, port int, protocol string) string {
	if kind == "stream" {
		return fmt.Sprintf("stream/%d/%s", port, protocol)
	}
	d := slices.Clone(domains)
	slices.Sort(d)
	return kind + "/" + strings.Join(d, ",")
}

// addHostKey records the natural key of a stored host.
func (n *Names) addHostKey(id, key string) {
	if n.hostKeys == nil {
		n.hostKeys, n.hostsByKey = map[string]string{}, map[string][]string{}
	}
	n.hostKeys[id] = key
	if !slices.Contains(n.hostsByKey[key], id) {
		n.hostsByKey[key] = append(n.hostsByKey[key], id)
	}
}

// hostKeyOf returns the natural key of a stored host ("" when unknown).
func (n *Names) hostKeyOf(id string) string { return n.hostKeys[id] }

// hostByKey returns the ID of the stored host with the name and natural key; false when not exactly one matches.
func (n *Names) hostByKey(name, key string) (string, bool) {
	if key == "" {
		return "", false
	}
	if ids := n.hostsByKey[key]; len(ids) == 1 && n.names[KindHost][ids[0]] == name {
		return ids[0], true
	}
	return "", false
}

// hostRef resolves the host of a default check: the stored host with the name and key (host_key); with a key that no
// stored host has, pending when the document creates a host of that name; else the name as Names.ID resolves it
// (pending, missing, or not ok when more than one stored host has the name).
func (n *Names) hostRef(name, key string) (id string, pending, ok bool) {
	if id, found := n.hostByKey(name, key); found {
		return id, false, true
	}
	if key != "" && n.pending[KindHost][name] {
		return "", true, true
	}
	return n.ID(KindHost, name)
}

// hostAmbiguous reports whether the host reference name/key cannot pick one of several stored hosts with the name.
func (n *Names) hostAmbiguous(name, key string) bool {
	if _, pending, ok := n.hostRef(name, key); ok || pending {
		return false
	}
	return n.ambiguous(KindHost, name)
}

// NewNames returns empty Names.
func NewNames() *Names {
	return &Names{ids: map[string]map[string][]string{}, names: map[string]map[string]string{}, pending: map[string]map[string]bool{},
		blocked: map[string]map[string]bool{}}
}

// LoadNames returns the Names of the stored objects the caller of r can read.
func LoadNames(ctx context.Context, r REST) (*Names, error) {
	n := NewNames()
	return n, n.reload(ctx, r)
}

// Add records a stored object.
func (n *Names) Add(kind, id, name string) {
	if n.ids[kind] == nil {
		n.ids[kind], n.names[kind] = map[string][]string{}, map[string]string{}
	}
	if !slices.Contains(n.ids[kind][name], id) {
		n.ids[kind][name] = append(n.ids[kind][name], id)
	}
	n.names[kind][id] = name
}

// AddPending records a new object of the document: references to it resolve as pending until it is stored.
func (n *Names) AddPending(kind, name string) {
	if n.pending[kind] == nil {
		n.pending[kind] = map[string]bool{}
	}
	n.pending[kind][name] = true
}

// Block records a document object that is blocked in this import: references to it are blocked too
// (reference_blocked).
func (n *Names) Block(kind, name string) {
	if n.blocked[kind] == nil {
		n.blocked[kind] = map[string]bool{}
	}
	n.blocked[kind][name] = true
}

// Blocked reports whether the document object kind/name is blocked in this import.
func (n *Names) Blocked(kind, name string) bool { return n.blocked[kind][name] }

// ID resolves a name: the ID of the one stored object of that name (pending false), else pending true when the
// document creates it. ok is false when no object or more than one stored object has the name.
func (n *Names) ID(kind, name string) (id string, pending, ok bool) {
	switch ids := n.ids[kind][name]; {
	case len(ids) == 1:
		return ids[0], false, true
	case len(ids) > 1:
		return "", false, false
	}
	if n.pending[kind][name] {
		return "", true, true
	}
	return "", false, false
}

// ambiguous reports whether more than one stored object of kind has the name.
func (n *Names) ambiguous(kind, name string) bool { return len(n.ids[kind][name]) > 1 }

// Name returns the name of a stored object.
func (n *Names) Name(kind, id string) (string, bool) {
	name, ok := n.names[kind][id]
	return name, ok
}

// nameLists are the list operations Names reads: item kind → operation and the answer's list field.
var nameLists = []struct{ kind, op, field string }{
	{KindHost, "list-hosts", "hosts"},
	{KindSite, "list-sites", "sites"},
	{KindApp, "list-apps", "apps"},
	{KindUptimeMonitor, "list-uptime-monitors", "monitors"},
	{KindStatusPage, "list-status-pages", "status_pages"},
	{KindNotificationChannel, "list-notification-channels", "channels"},
}

// reload reads the stored objects again and keeps the pending names. A list the caller may not read (or that is
// unavailable, like apps outside apps mode) stays empty.
func (n *Names) reload(ctx context.Context, r REST) error {
	n.ids, n.names = map[string]map[string][]string{}, map[string]map[string]string{}
	n.hostKeys, n.hostsByKey = nil, nil
	for _, l := range nameLists {
		var out map[string]json.RawMessage
		err := r.Call(ctx, l.op, nil, nil, &out)
		if re := (*RESTError)(nil); errors.As(err, &re) {
			continue
		}
		var list []struct {
			ID      string   `json:"id"`
			Name    string   `json:"name"`
			Managed string   `json:"managed"`
			Kind    string   `json:"kind"`    // hosts
			Domains []string `json:"domains"` // hosts
			Stream  *struct {
				Port     int    `json:"port"`
				Protocol string `json:"protocol"`
			} `json:"stream"` // stream hosts
		}
		if err == nil && out[l.field] != nil {
			err = json.Unmarshal(out[l.field], &list)
		}
		if err != nil {
			return fmt.Errorf("config: %s: %w", l.op, err)
		}
		for _, x := range list {
			if x.Managed != "" {
				continue // a default check shares the name of its host
			}
			n.Add(l.kind, x.ID, x.Name)
			if l.kind == KindHost {
				port, proto := 0, ""
				if x.Stream != nil {
					port, proto = x.Stream.Port, x.Stream.Protocol
				}
				n.addHostKey(x.ID, HostKey(x.Kind, x.Domains, port, proto))
			}
		}
	}
	return nil
}

// Exporter is what an export section uses: REST calls as the caller and the names of stored objects. Secrets is the
// secrets flag of the export; v2 sections never export a secret, also not with it. HostID is set for the export of
// one host.
type Exporter struct {
	REST    REST
	Names   *Names
	Secrets bool
	HostID  string
}

// Strip reduces obj (the GET answer of an object) to the top-level body fields of updateOp, without write-only and
// secret fields. The section then replaces IDs by names.
func (e *Exporter) Strip(updateOp string, obj map[string]any) map[string]any {
	return strip(e.REST, updateOp, obj)
}

// Planner is what an import section uses to plan one stage. The pre-flight runs every section's plan once against
// the stored state (queued operations are checked with dry_run=true); the import runs it again right before the
// section's stage, against the state the earlier stages left, and calls the queued operations for real.
type Planner struct {
	REST  REST
	Names *Names
	Stage int

	items   []*Item
	queue   []*queued
	pending map[*Item]bool // items that use an object this import creates
}

type queued struct {
	it     *Item
	op     string
	params map[string]string
	body   any
	then   func(json.RawMessage) error
}

// Item starts a plan item; the section sets its Status (new, update or unchanged) and adds messages. A blocking
// message makes it blocked.
func (p *Planner) Item(kind, name string) *Item {
	it := &Item{Kind: kind, Name: name}
	p.items = append(p.items, it)
	return it
}

// Add adds a message to an item.
func (p *Planner) Add(it *Item, severity, code, format string, a ...any) {
	it.add(severity, code, format, a...)
}

// Ref resolves a reference of it to an object of kind by name. A stored object returns its ID; an object this import
// creates returns "" and marks it (its operations are checked at import time, info checked_at_import); an unknown
// name adds a blocking reference_missing message, an object that is blocked in this import a blocking
// reference_blocked message, and both return "".
func (p *Planner) Ref(it *Item, kind, name string) string {
	if p.Names.Blocked(kind, name) {
		it.add(SeverityBlocking, "reference_blocked", "%s %q is blocked in this import.", capital(Label(kind)), name)
		return ""
	}
	id, pending, ok := p.Names.ID(kind, name)
	switch {
	case pending:
		if p.pending == nil {
			p.pending = map[*Item]bool{}
		}
		p.pending[it] = true
	case !ok:
		it.add(SeverityBlocking, "reference_missing", "%s %q is neither in the document nor in npme (or more than one has this name).",
			capital(Label(kind)), name)
	}
	return id
}

// RefHost is Ref for a host by name and host_key key: the stored host with both, pending when no stored host has the
// key and the document creates a host of that name, else Ref by the name.
func (p *Planner) RefHost(it *Item, name, key string) string {
	if id, found := p.Names.hostByKey(name, key); found {
		return id
	}
	if key != "" && p.Names.pending[KindHost][name] && !p.Names.Blocked(KindHost, name) {
		if p.pending == nil {
			p.pending = map[*Item]bool{}
		}
		p.pending[it] = true
		return ""
	}
	return p.Ref(it, KindHost, name)
}

// Queue adds a REST operation for it; operations run in queue order. params with an empty value or a body of type
// func() (any, error) are resolved when the operation runs, so they can use the result of an earlier operation of
// the same stage (then receives the JSON answer, for example to record the ID of a created object with Names.Add).
// Such an operation is not checked in the pre-flight (info checked_at_import).
func (p *Planner) Queue(it *Item, op string, params map[string]string, body any, then func(json.RawMessage) error) {
	p.queue = append(p.queue, &queued{it: it, op: op, params: params, body: body, then: then})
}

// Same reports whether the document entry doc changes nothing on current (the GET answer reduced by Strip): every
// field of doc equals the stored one as canonical JSON; fields doc leaves out are not compared. A secret field with a
// value in doc is always a change; a field that is not in the body of updateOp is always a change (the REST
// operation refuses it).
func (p *Planner) Same(updateOp string, current, doc map[string]any) bool {
	fields, _ := p.REST.BodyFields(updateOp)
	for k, v := range doc {
		switch {
		case secret(p.REST, updateOp, k):
			if v != nil {
				return false
			}
		case !slices.Contains(fields, k):
			return false
		default:
			cv, ok := current[k]
			if !ok || canonical(cv) != canonical(v) {
				return false
			}
		}
	}
	return true
}

// deferred reports whether q can only be checked when it runs.
func (p *Planner) deferred(q *queued) bool {
	if p.pending[q.it] {
		return true
	}
	if _, lazy := q.body.(func() (any, error)); lazy {
		return true
	}
	for _, v := range q.params {
		if v == "" {
			return true
		}
	}
	return false
}

// call runs q (dryRun adds dry_run=true).
func (p *Planner) call(ctx context.Context, q *queued, dryRun bool) (json.RawMessage, error) {
	params := maps.Clone(q.params)
	if params == nil {
		params = map[string]string{}
	}
	if dryRun {
		params["dry_run"] = "true"
	}
	body := q.body
	if f, ok := body.(func() (any, error)); ok {
		var err error
		if body, err = f(); err != nil {
			return nil, err
		}
	}
	var out json.RawMessage
	if err := p.REST.Call(ctx, q.op, params, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// preflight checks every queued operation of an item that is not blocked with dry_run=true. A problem answer
// becomes a blocking message (code and detail of the problem).
func (p *Planner) preflight(ctx context.Context) error {
	noted := map[*Item]bool{}
	for _, q := range p.queue {
		if q.it.blocked() {
			continue
		}
		if p.deferred(q) {
			if !noted[q.it] {
				noted[q.it] = true
				q.it.add(SeverityInfo, "checked_at_import", "Checked when it is imported: it uses an object this import creates.")
			}
			continue
		}
		_, err := p.call(ctx, q, true)
		var re *RESTError
		switch {
		case errors.Is(err, ErrNoDryRun):
		case errors.As(err, &re):
			q.it.add(SeverityBlocking, re.Code, "%s", re.Detail)
		case err != nil:
			return err
		}
	}
	return nil
}

// finish sets the final status of every item.
func (p *Planner) finish() {
	for _, it := range p.items {
		if it.blocked() {
			it.Status = StatusBlocked
		} else if it.Status == "" {
			it.Status = StatusUnchanged
		}
	}
}
