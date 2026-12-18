package configdoc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
)

// The operations sections: uptime monitors with status pages (stage 4) and notification channels with rules
// (stage 5). Neither is part of a single-host export. Channel secrets are never exported (secretFields); Web Push
// subscriptions and the VAPID key are bound to the browsers and never part of the document. Default checks of hosts
// (managed monitors) are exported with managed and host; the import only changes their settings, never creates one.

const (
	opUpdateChannel    = "update-notification-channel"
	opUpdateRule       = "update-notification-rule"
	opUpdateMonitor    = "update-uptime-monitor"
	opUpdateStatusPage = "update-status-page"
)

// managedDerived are the http fields of a default check that follow its host (with name, type, host_id and tcp).
var managedDerived = []string{"url", "host_header", "verify_tls", "follow_redirects"}

func exportNotify(ctx context.Context, e *Exporter, d *Doc) error {
	if e.HostID != "" {
		return nil
	}
	channels, err := opsList(ctx, e.REST, "list-notification-channels", "channels")
	if opsSkip(d, "notifications", err) {
		return nil
	}
	if err != nil {
		return err
	}
	rules, err := opsList(ctx, e.REST, "list-notification-rules", "rules")
	if opsSkip(d, "notifications", err) {
		return nil
	}
	if err != nil {
		return err
	}
	n := &Notifications{}
	for _, c := range channels {
		body := e.Strip(opUpdateChannel, c)
		delete(body, "name")
		n.Channels = append(n.Channels, Channel{Name: opsStr(c, "name"), Body: body})
	}
	for _, r := range rules {
		body := e.Strip(opUpdateRule, r)
		delete(body, "name")
		delete(body, "channel_ids")
		delete(body, "host_ids")
		rule := Rule{Name: opsStr(r, "name"), Body: body}
		var ok bool
		if rule.Channels, ok = opsNames(e.Names, KindNotificationChannel, r["channel_ids"]); !ok {
			d.Skipped = append(d.Skipped, fmt.Sprintf("notification rule %q: not exported (a channel it uses cannot be read)", rule.Name))
			continue
		}
		if rule.Hosts, ok = opsNames(e.Names, KindHost, r["host_ids"]); !ok {
			d.Skipped = append(d.Skipped, fmt.Sprintf("notification rule %q: not exported (a host it uses cannot be read)", rule.Name))
			continue
		}
		n.Rules = append(n.Rules, rule)
	}
	if len(n.Channels)+len(n.Rules) > 0 {
		d.Notifications = n
	}
	return nil
}

func exportUptime(ctx context.Context, e *Exporter, d *Doc) error {
	if e.HostID != "" {
		return nil
	}
	monitors, err := opsList(ctx, e.REST, "list-uptime-monitors", "monitors")
	if opsSkip(d, "uptime", err) {
		return nil
	}
	if err != nil {
		return err
	}
	pages, err := opsList(ctx, e.REST, "list-status-pages", "status_pages")
	if opsSkip(d, "uptime", err) {
		return nil
	}
	if err != nil {
		return err
	}
	u := &Uptime{}
	for _, m := range monitors {
		body := e.Strip(opUpdateMonitor, m)
		delete(body, "name")
		delete(body, "host_id")
		mon := Monitor{Name: opsStr(m, "name"), Managed: opsStr(m, "managed"), Body: body}
		if id := opsStr(m, "host_id"); id != "" {
			name, ok := e.Names.Name(KindHost, id)
			if !ok {
				d.Skipped = append(d.Skipped, fmt.Sprintf("uptime monitor %q: not exported (its host cannot be read)", mon.Name))
				continue
			}
			mon.Host = name
		}
		if mon.Managed != "" {
			// the fields that follow the host are left out: the import never changes them
			delete(body, "type")
			delete(body, "tcp")
			if h, ok := body["http"].(map[string]any); ok {
				h = maps.Clone(h)
				for _, k := range managedDerived {
					delete(h, k)
				}
				body["http"] = h
			}
		}
		u.Monitors = append(u.Monitors, mon)
	}
	for _, sp := range pages {
		body := e.Strip(opUpdateStatusPage, sp)
		delete(body, "name")
		delete(body, "host_id")
		delete(body, "monitors")
		page := StatusPage{Name: opsStr(sp, "name"), Body: body}
		ok := true
		if id := opsStr(sp, "host_id"); id != "" {
			page.Host, ok = e.Names.Name(KindHost, id)
		}
		list, _ := sp["monitors"].([]any)
		for _, x := range list {
			pm, _ := x.(map[string]any)
			name, found := e.Names.Name(KindUptimeMonitor, opsStr(pm, "monitor_id"))
			ok = ok && found
			page.Monitors = append(page.Monitors, StatusPageMonitor{Monitor: name, Label: opsStr(pm, "label")})
		}
		if !ok {
			d.Skipped = append(d.Skipped, fmt.Sprintf("status page %q: not exported (its host or a monitor cannot be read)", page.Name))
			continue
		}
		u.StatusPages = append(u.StatusPages, page)
	}
	if len(u.Monitors)+len(u.StatusPages) > 0 {
		d.Uptime = u
	}
	return nil
}

// planNotify plans the channels, then the rules (which use the channels by name). Matched by name.
func planNotify(ctx context.Context, p *Planner, d Doc) error {
	n := d.Notifications
	if n == nil || len(n.Channels)+len(n.Rules) == 0 {
		return nil
	}
	stored, re, err := opsListForPlan(ctx, p.REST, "list-notification-channels", "channels")
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, c := range n.Channels {
		it := p.Item(KindNotificationChannel, c.Name)
		if !opsReady(p, it, re, seen, c.Name) {
			continue
		}
		body := opsBody(c.Body, c.Name)
		cur := opsByName(stored, c.Name)
		if typ, _ := body["type"].(string); typ == "webpush" && (cur == nil || cur["type"] != "webpush") {
			it.add(SeverityInfo, "push_resubscribe",
				"Browsers must subscribe again: browser subscriptions are never part of the document.")
		}
		if cur == nil {
			p.Names.AddPending(KindNotificationChannel, c.Name)
		}
		opsObject(p, it, "create-notification-channel", opUpdateChannel, cur,
			func() (map[string]any, error) { return body, nil }, opsRecordID(p.Names, KindNotificationChannel, c.Name, "channel"))
	}

	stored, re, err = opsListForPlan(ctx, p.REST, "list-notification-rules", "rules")
	if err != nil {
		return err
	}
	seen = map[string]bool{}
	for _, r := range n.Rules {
		it := p.Item(KindNotificationRule, r.Name)
		if !opsReady(p, it, re, seen, r.Name) {
			continue
		}
		for _, name := range r.Channels {
			p.Ref(it, KindNotificationChannel, name)
		}
		for _, name := range r.Hosts {
			p.Ref(it, KindHost, name)
		}
		if it.blocked() {
			continue
		}
		opsObject(p, it, "create-notification-rule", opUpdateRule, opsByName(stored, r.Name), func() (map[string]any, error) {
			body := opsBody(r.Body, r.Name)
			ch, err := opsResolve(p.Names, KindNotificationChannel, r.Channels)
			if err != nil {
				return nil, err
			}
			hs, err := opsResolve(p.Names, KindHost, r.Hosts)
			if err != nil {
				return nil, err
			}
			body["channel_ids"], body["host_ids"] = ch, hs
			return body, nil
		}, nil)
	}
	return nil
}

// planUptime plans the monitors, then the status pages (which use monitors by name). Monitors of your own match by
// name and type; default checks match by host and managed and are never created; status pages match by name.
func planUptime(ctx context.Context, p *Planner, d Doc) error {
	u := d.Uptime
	if u == nil || len(u.Monitors)+len(u.StatusPages) == 0 {
		return nil
	}
	stored, re, err := opsListForPlan(ctx, p.REST, "list-uptime-monitors", "monitors")
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, m := range u.Monitors {
		if m.Managed != "" {
			planManaged(p, m, stored, re, seen)
			continue
		}
		typ, _ := m.Body["type"].(string)
		it := p.Item(KindUptimeMonitor, m.Name)
		if !opsReady(p, it, re, seen, "user\x00"+m.Name+"\x00"+typ) {
			continue
		}
		var cur map[string]any
		for _, s := range stored {
			if opsStr(s, "managed") == "" && opsStr(s, "name") == m.Name && opsStr(s, "type") == typ {
				if cur != nil {
					it.add(SeverityBlocking, "duplicate_name",
						"npme has more than one %s monitor named %q: rename one of them in npme.", typ, m.Name)
					break
				}
				cur = s
			}
		}
		if m.Host != "" {
			p.Ref(it, KindHost, m.Host)
		}
		if it.blocked() {
			continue
		}
		build := func() (map[string]any, error) {
			body := opsBody(m.Body, m.Name)
			hs, err := opsResolve(p.Names, KindHost, opsOne(m.Host))
			if err != nil {
				return nil, err
			}
			body["host_id"] = ""
			if len(hs) == 1 {
				body["host_id"] = hs[0]
			}
			if cur != nil {
				delete(body, "enabled") // pause-uptime-monitor / resume-uptime-monitor change it
			}
			return body, nil
		}
		if cur == nil {
			p.Names.AddPending(KindUptimeMonitor, m.Name)
		}
		opsObject(p, it, "create-uptime-monitor", opUpdateMonitor, cur, build, opsRecordID(p.Names, KindUptimeMonitor, m.Name, "monitor"))
		if cur != nil {
			opsEnabled(p, it, cur, m.Body["enabled"])
		}
	}

	pages, re, err := opsListForPlan(ctx, p.REST, "list-status-pages", "status_pages")
	if err != nil {
		return err
	}
	seen = map[string]bool{}
	for _, sp := range u.StatusPages {
		it := p.Item(KindStatusPage, sp.Name)
		if !opsReady(p, it, re, seen, sp.Name) {
			continue
		}
		if sp.Host != "" {
			p.Ref(it, KindHost, sp.Host)
		}
		for _, m := range sp.Monitors {
			p.Ref(it, KindUptimeMonitor, m.Monitor)
		}
		if it.blocked() {
			continue
		}
		opsObject(p, it, "create-status-page", opUpdateStatusPage, opsByName(pages, sp.Name), func() (map[string]any, error) {
			body := opsBody(sp.Body, sp.Name)
			hs, err := opsResolve(p.Names, KindHost, opsOne(sp.Host))
			if err != nil {
				return nil, err
			}
			body["host_id"] = ""
			if len(hs) == 1 {
				body["host_id"] = hs[0]
			}
			list := make([]any, 0, len(sp.Monitors))
			for _, m := range sp.Monitors {
				ids, err := opsResolve(p.Names, KindUptimeMonitor, []string{m.Monitor})
				if err != nil {
					return nil, err
				}
				pm := map[string]any{"monitor_id": ids[0]}
				if m.Label != "" {
					pm["label"] = m.Label
				}
				list = append(list, pm)
			}
			body["monitors"] = list
			return body, nil
		}, opsRecordID(p.Names, KindStatusPage, sp.Name, "status_page"))
	}
	return nil
}

// planManaged plans a default check of a host: it changes only the fields update-uptime-monitor accepts for it
// and never creates one (npme creates it after the host).
func planManaged(p *Planner, m Monitor, stored []map[string]any, re *RESTError, seen map[string]bool) {
	name := m.Name
	if name == "" {
		name = m.Host + " (" + m.Managed + ")"
	}
	it := p.Item(KindUptimeMonitor, name)
	if !opsReady(p, it, re, seen, "managed\x00"+m.Host+"\x00"+m.Managed) {
		return
	}
	switch {
	case m.Managed != "http" && m.Managed != "tcp" && m.Managed != "passive":
		it.add(SeverityBlocking, "invalid_input", "managed must be http, tcp or passive.")
		return
	case m.Host == "":
		it.add(SeverityBlocking, "invalid_input", "A default check (managed) needs its host.")
		return
	}
	hostID, pending, ok := p.Names.ID(KindHost, m.Host)
	if !ok {
		p.Ref(it, KindHost, m.Host) // adds reference_missing
		return
	}
	var cur map[string]any
	if !pending {
		for _, s := range stored {
			if opsStr(s, "host_id") == hostID && opsStr(s, "managed") == m.Managed {
				cur = s
				break
			}
		}
	}
	if cur == nil {
		if pending {
			it.add(SeverityWarning, "managed_monitor_later",
				"npme creates this default check after the host; import again to apply these settings.")
		} else {
			it.add(SeverityWarning, "managed_monitor_later",
				"npme has no default %s check for this host yet (it creates one when default checks are on); import again to apply these settings.", m.Managed)
		}
		return
	}
	current := strip(p.REST, opUpdateMonitor, cur)
	opsObject(p, it, "", opUpdateMonitor, cur, func() (map[string]any, error) {
		body := maps.Clone(m.Body)
		if body == nil {
			body = map[string]any{}
		}
		for _, k := range []string{"name", "type", "host_id", "enabled", "tcp"} {
			delete(body, k)
		}
		if h, ok := body["http"].(map[string]any); ok {
			h = maps.Clone(h)
			for _, k := range managedDerived {
				delete(h, k)
			}
			stored, _ := current["http"].(map[string]any)
			body["http"] = Merge(stored, h)
		}
		return body, nil
	}, nil)
	opsEnabled(p, it, cur, m.Body["enabled"])
}

// opsReady starts an item: a problem of the list operation blocks it, and so does a second document entry with the
// same key. It reports whether planning can go on.
func opsReady(p *Planner, it *Item, re *RESTError, seen map[string]bool, key string) bool {
	switch {
	case re != nil:
		it.add(SeverityBlocking, re.Code, "%s", re.Detail)
	case seen[key]:
		it.add(SeverityBlocking, "duplicate_name", "The document has this %s more than once.", Label(it.Kind))
	}
	seen[key] = true
	return !it.blocked()
}

// opsObject sets the status of it and queues its create (cur nil) or update operation. build makes the body; it is
// built at once when every reference of it is stored, else when the operation runs. An update sends the stored
// fields overlaid with the built ones and is left out when they change nothing.
func opsObject(p *Planner, it *Item, createOp, updateOp string, cur map[string]any, build func() (map[string]any, error), then func(json.RawMessage) error) {
	op, params, current := createOp, map[string]string(nil), map[string]any(nil)
	it.Status = StatusNew
	if cur != nil {
		it.ExistingID = opsStr(cur, "id")
		op, params, current = updateOp, map[string]string{"id": it.ExistingID}, strip(p.REST, updateOp, cur)
		it.Status = StatusUpdate
	}
	if p.pending[it] {
		p.Queue(it, op, params, func() (any, error) {
			b, err := build()
			if err != nil {
				return nil, err
			}
			return Merge(current, b), nil
		}, then)
		return
	}
	b, err := build()
	if err != nil {
		re := &RESTError{Code: "invalid_input", Detail: err.Error()}
		errors.As(err, &re)
		it.add(SeverityBlocking, re.Code, "%s", re.Detail)
		return
	}
	if cur != nil && p.Same(updateOp, current, b) {
		it.Status = StatusUnchanged
		return
	}
	p.Queue(it, op, params, Merge(current, b), then)
}

// opsEnabled queues pause-uptime-monitor or resume-uptime-monitor when the document's enabled (a bool) differs from
// the stored monitor cur.
func opsEnabled(p *Planner, it *Item, cur map[string]any, doc any) {
	want, ok := doc.(bool)
	if !ok || it.blocked() || cur["enabled"] == want {
		return
	}
	op := "pause-uptime-monitor"
	if want {
		op = "resume-uptime-monitor"
	}
	it.Status = StatusUpdate
	p.Queue(it, op, map[string]string{"id": opsStr(cur, "id")}, nil, nil)
}

// opsList returns the objects of a list operation's answer field.
func opsList(ctx context.Context, r REST, op, field string) ([]map[string]any, error) {
	var out map[string]json.RawMessage
	if err := r.Call(ctx, op, nil, nil, &out); err != nil {
		return nil, err
	}
	var list []map[string]any
	if raw := out[field]; raw != nil {
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("config: %s: %w", op, err)
		}
	}
	return list, nil
}

// opsListForPlan is opsList for a plan: a problem answer comes back as re (it blocks the section's items).
func opsListForPlan(ctx context.Context, r REST, op, field string) ([]map[string]any, *RESTError, error) {
	list, err := opsList(ctx, r, op, field)
	var re *RESTError
	if errors.As(err, &re) {
		return nil, re, nil
	}
	return list, nil, err
}

// opsSkip records a section the export leaves out because a list operation answered with a problem.
func opsSkip(d *Doc, key string, err error) bool {
	var re *RESTError
	if !errors.As(err, &re) {
		return false
	}
	d.Skipped = append(d.Skipped, fmt.Sprintf("section %s: not exported (%s)", key, re.Code))
	return true
}

// opsRecordID returns a then function that records the ID of a created object (answer field field) under name.
func opsRecordID(n *Names, kind, name, field string) func(json.RawMessage) error {
	return func(raw json.RawMessage) error {
		var out map[string]json.RawMessage
		var obj struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return fmt.Errorf("config: decode the created %s: %w", Label(kind), err)
		}
		if err := json.Unmarshal(out[field], &obj); err != nil || obj.ID == "" {
			return fmt.Errorf("config: the answer has no ID of the created %s", Label(kind))
		}
		n.Add(kind, obj.ID, name)
		return nil
	}
}

// opsResolve returns the IDs of stored objects by name; a name without exactly one stored object is a 422
// reference_missing (for example an object of this import that was not created).
func opsResolve(n *Names, kind string, names []string) ([]string, error) {
	ids := make([]string, 0, len(names))
	for _, name := range names {
		id, _, ok := n.ID(kind, name)
		if !ok || id == "" {
			return nil, &RESTError{Status: 422, Code: "reference_missing",
				Detail: fmt.Sprintf("%s %q is not in npme (or more than one has this name).", capital(Label(kind)), name)}
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// opsNames maps a JSON list of IDs to names; ok is false when one has no name.
func opsNames(n *Names, kind string, v any) ([]string, bool) {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		id, _ := x.(string)
		name, ok := n.Name(kind, id)
		if !ok {
			return nil, false
		}
		out = append(out, name)
	}
	return out, true
}

// opsBody is a copy of the inline body of a document entry with its name.
func opsBody(body map[string]any, name string) map[string]any {
	out := maps.Clone(body)
	if out == nil {
		out = map[string]any{}
	}
	out["name"] = name
	return out
}

func opsByName(list []map[string]any, name string) map[string]any {
	for _, x := range list {
		if opsStr(x, "name") == name {
			return x
		}
	}
	return nil
}

func opsStr(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func opsOne(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}
