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
// (managed monitors) are exported with managed and host, also on status pages; the import matches them by host and
// managed (never by name), only changes their settings and never creates one. Reference fields (rule channels and
// hosts, monitor host, status page host and monitors) follow the body rule: left out keeps the stored value.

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
		channels, ok := opsNames(e.Names, KindNotificationChannel, r["channel_ids"])
		if !ok {
			d.Skipped = append(d.Skipped, fmt.Sprintf("notification rule %q: not exported (a channel it uses cannot be read)", rule.Name))
			continue
		}
		hostNames, ok := opsNames(e.Names, KindHost, r["host_ids"])
		if !ok {
			d.Skipped = append(d.Skipped, fmt.Sprintf("notification rule %q: not exported (a host it uses cannot be read)", rule.Name))
			continue
		}
		rule.Channels, rule.Hosts = &channels, &hostNames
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
	byID := make(map[string]map[string]any, len(monitors))
	for _, m := range monitors {
		byID[opsStr(m, "id")] = m
		body := e.Strip(opUpdateMonitor, docCheckFrom(m))
		delete(body, "name")
		delete(body, "host_id")
		// the defaults (check from this instance, down rule all) are left out, so such monitors export as before
		if cf, _ := body["check_from"].(map[string]any); cf != nil && cf["mode"] == "local" {
			delete(body, "check_from")
		}
		if body["down_rule"] == "all" {
			delete(body, "down_rule")
		}
		mon := Monitor{Name: opsStr(m, "name"), Host: new(""), Managed: opsStr(m, "managed"), Body: body}
		if id := opsStr(m, "host_id"); id != "" {
			name, ok := e.Names.Name(KindHost, id)
			if !ok {
				d.Skipped = append(d.Skipped, fmt.Sprintf("uptime monitor %q: not exported (its host cannot be read)", mon.Name))
				continue
			}
			mon.Host = &name
			if e.Names.ambiguous(KindHost, name) {
				mon.HostKey = e.Names.hostKeyOf(id) // more than one host has this name
			}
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
		host, ok := "", true
		if id := opsStr(sp, "host_id"); id != "" {
			host, ok = e.Names.Name(KindHost, id)
		}
		entries := []StatusPageMonitor{}
		list, _ := sp["monitors"].([]any)
		for _, x := range list {
			pm, _ := x.(map[string]any)
			entry := StatusPageMonitor{Label: opsStr(pm, "label")}
			if opsStr(pm, "instance") != "" || opsStr(pm, "instance_name") != "" {
				// a monitor of another instance travels by names (IDs are those of this fleet)
				entry.Instance, entry.Monitor = opsStr(pm, "instance_name"), opsStr(pm, "monitor_name")
				if entry.Instance == "" || entry.Monitor == "" {
					d.Skipped = append(d.Skipped, fmt.Sprintf("status page %q: the entry %q of another instance is left out (the fleet controller has not resolved its names yet)",
						page.Name, entry.Label))
					continue
				}
				entries = append(entries, entry)
				continue
			}
			mon, found := byID[opsStr(pm, "monitor_id")]
			if managed := opsStr(mon, "managed"); found && managed != "" {
				// a default check is named by its host and managed: its name is the host's and not unique
				entry.Host, found = e.Names.Name(KindHost, opsStr(mon, "host_id"))
				entry.Managed = managed
				if found && e.Names.ambiguous(KindHost, entry.Host) {
					entry.HostKey = e.Names.hostKeyOf(opsStr(mon, "host_id")) // more than one host has this name
				}
			} else {
				entry.Monitor, found = e.Names.Name(KindUptimeMonitor, opsStr(pm, "monitor_id"))
			}
			ok = ok && found
			entries = append(entries, entry)
		}
		page.Host, page.Monitors = &host, &entries
		if host != "" && e.Names.ambiguous(KindHost, host) {
			page.HostKey = e.Names.hostKeyOf(opsStr(sp, "host_id")) // more than one host has this name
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
		for _, name := range opsList0(r.Channels) {
			p.Ref(it, KindNotificationChannel, name)
		}
		for _, name := range opsList0(r.Hosts) {
			p.Ref(it, KindHost, name)
		}
		if it.blocked() {
			continue
		}
		cur := opsByName(stored, r.Name)
		opsObject(p, it, "create-notification-rule", opUpdateRule, cur, func() (map[string]any, error) {
			body := opsBody(r.Body, r.Name)
			// a reference field the document leaves out keeps the stored references (a new rule: none)
			if r.Channels != nil || cur == nil {
				ch, err := opsResolve(p.Names, KindNotificationChannel, opsList0(r.Channels))
				if err != nil {
					return nil, err
				}
				body["channel_ids"] = ch
			}
			if r.Hosts != nil || cur == nil {
				hs, err := opsResolve(p.Names, KindHost, opsList0(r.Hosts))
				if err != nil {
					return nil, err
				}
				body["host_ids"] = hs
			}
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
	for i := range stored {
		stored[i] = docCheckFrom(stored[i])
	}
	instances, role, err := planInstances(ctx, p, u.Monitors)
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
		if host := opsStr0(m.Host); host != "" {
			p.RefHost(it, host, m.HostKey)
		}
		// outside a controller a monitor that checks from other instances is imported to check from this instance
		local := role != "" && role != "controller" && docMulti(m.Body)
		if local {
			it.add(SeverityWarning, "check_from_local",
				"Monitor %q checks from other instances, which needs the fleet controller role; it is imported to check from this instance.", m.Name)
		}
		if instances != nil {
			for _, name := range checkFromInstances(m.Body) {
				if name != "local" && !instances[name] {
					it.add(SeverityBlocking, "reference_missing", "Fleet instance %q (check_from) is not an instance of this controller.", name)
				}
			}
		}
		if it.blocked() {
			continue
		}
		build := func() (map[string]any, error) {
			body := opsBody(m.Body, m.Name)
			if local {
				body["check_from"], body["down_rule"] = map[string]any{"mode": "local"}, "all"
			}
			if m.Host != nil || cur == nil { // left out: the stored host stays
				id, err := opsHostID(p.Names, opsStr0(m.Host), m.HostKey)
				if err != nil {
					return nil, err
				}
				body["host_id"] = id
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
		if host := opsStr0(sp.Host); host != "" {
			p.RefHost(it, host, sp.HostKey)
		}
		// entries holds the monitors of the page: the ID of a default check (resolved now; one that does not exist
		// yet is left out with a warning) or the name of a monitor of your own
		type entry struct{ id, name, label, instance string }
		var entries []entry
		if sp.Monitors != nil {
			for _, m := range *sp.Monitors {
				switch {
				case m.Instance != "" && (m.Monitor == "" || m.Host != "" || m.HostKey != "" || m.Managed != ""):
					it.add(SeverityBlocking, "invalid_input", "A status page monitor of another instance names instance and monitor (its name on that instance) only.")
				case m.Instance != "":
					it.add(SeverityWarning, "remote_monitor_later",
						"Monitor %q of instance %q is resolved by the fleet controller at its next status sync.", m.Monitor, m.Instance)
					entries = append(entries, entry{name: m.Monitor, label: m.Label, instance: m.Instance})
				case m.Monitor != "" && (m.Host != "" || m.HostKey != "" || m.Managed != ""):
					it.add(SeverityBlocking, "invalid_input", "A status page monitor names either monitor or host and managed, not both.")
				case m.Monitor != "":
					p.Ref(it, KindUptimeMonitor, m.Monitor)
					entries = append(entries, entry{name: m.Monitor, label: m.Label})
				case m.Host == "" || !validManaged(m.Managed):
					it.add(SeverityBlocking, "invalid_input",
						"A status page monitor needs monitor (the name of a monitor of your own) or host and managed (http, tcp or passive).")
				default:
					if id := statusManaged(p, it, stored, m.Host, m.HostKey, m.Managed); id != "" {
						entries = append(entries, entry{id: id, label: m.Label})
					}
				}
			}
		}
		if it.blocked() {
			continue
		}
		cur := inputMonitors(opsByName(pages, sp.Name))
		opsObject(p, it, "create-status-page", opUpdateStatusPage, cur, func() (map[string]any, error) {
			body := opsBody(sp.Body, sp.Name)
			// a reference field the document leaves out keeps the stored value (a new page: none)
			if sp.Host != nil || cur == nil {
				id, err := opsHostID(p.Names, opsStr0(sp.Host), sp.HostKey)
				if err != nil {
					return nil, err
				}
				body["host_id"] = id
			}
			if sp.Monitors != nil || cur == nil {
				list := make([]any, 0, len(entries))
				for _, e := range entries {
					if e.instance != "" {
						pm := map[string]any{"instance_name": e.instance, "monitor_name": e.name}
						if e.label != "" {
							pm["label"] = e.label
						}
						list = append(list, pm)
						continue
					}
					id := e.id
					if id == "" {
						ids, err := opsResolve(p.Names, KindUptimeMonitor, []string{e.name})
						if err != nil {
							return nil, err
						}
						id = ids[0]
					}
					pm := map[string]any{"monitor_id": id}
					if e.label != "" {
						pm["label"] = e.label
					}
					list = append(list, pm)
				}
				body["monitors"] = list
			}
			return body, nil
		}, opsRecordID(p.Names, KindStatusPage, sp.Name, "status_page"))
	}
	return nil
}

// inputMonitors returns the stored page sp with its monitors in the input form of update-status-page: monitor_id and
// label, for a monitor of another instance its names (or instance and monitor_id while the names are not resolved),
// so the comparison with the document and a kept monitor list never carry answer-only fields (fetched_at, error).
func inputMonitors(sp map[string]any) map[string]any {
	list, ok := sp["monitors"].([]any)
	if !ok {
		return sp
	}
	out := make([]any, 0, len(list))
	for _, x := range list {
		pm, _ := x.(map[string]any)
		in := map[string]any{"label": pm["label"]}
		switch {
		case opsStr(pm, "instance") == "" && opsStr(pm, "instance_name") == "":
			in["monitor_id"] = pm["monitor_id"]
		case opsStr(pm, "instance_name") != "" && opsStr(pm, "monitor_name") != "":
			in["instance_name"], in["monitor_name"] = pm["instance_name"], pm["monitor_name"]
		default:
			for _, k := range []string{"instance", "monitor_id", "instance_name", "monitor_name"} {
				if v := opsStr(pm, k); v != "" {
					in[k] = v
				}
			}
		}
		out = append(out, in)
	}
	sp = maps.Clone(sp)
	sp["monitors"] = out
	return sp
}

// statusManaged resolves a default check on a status page by its host and managed: the ID of the stored monitor, or
// "" when the entry is left out of the page. A default check that does not exist yet (its host is new, or npme has not
// created it yet) and one of a host name npme has more than once only add a warning; a host that is neither in the
// document nor in npme, or that is blocked in this import, blocks. hostKey (host_key) picks one of several hosts with
// the name.
func statusManaged(p *Planner, it *Item, stored []map[string]any, host, hostKey, managed string) string {
	if p.Names.hostAmbiguous(host, hostKey) {
		it.add(SeverityWarning, "managed_monitor_ambiguous",
			"npme has more than one host named %q: its default %s check is left out of this status page (rename one of the hosts to add it).",
			host, managed)
		return ""
	}
	hostID, pending, ok := p.Names.hostRef(host, hostKey)
	if !ok || p.Names.Blocked(KindHost, host) {
		p.Ref(it, KindHost, host) // adds reference_missing or reference_blocked
		return ""
	}
	if !pending {
		for _, s := range stored {
			if opsStr(s, "host_id") == hostID && opsStr(s, "managed") == managed {
				return opsStr(s, "id")
			}
		}
	}
	it.add(SeverityWarning, "managed_monitor_later",
		"The default %s check of host %q does not exist yet (npme creates it after the host): the status page is saved without it; import again to add it.",
		managed, host)
	return ""
}

func validManaged(s string) bool { return s == "http" || s == "tcp" || s == "passive" }

// planManaged plans a default check of a host: it changes only the fields update-uptime-monitor accepts for it
// and never creates one (npme creates it after the host).
func planManaged(p *Planner, m Monitor, stored []map[string]any, re *RESTError, seen map[string]bool) {
	host := opsStr0(m.Host)
	name := m.Name
	if name == "" {
		name = host + " (" + m.Managed + ")"
	}
	it := p.Item(KindUptimeMonitor, name)
	key := "managed\x00" + host + "\x00" + m.HostKey + "\x00" + m.Managed
	if re == nil && seen[key] {
		// two hosts with the same name export two default checks with the same host and managed
		it.add(SeverityWarning, "managed_monitor_ambiguous",
			"The document has the default %s check of host %q more than once (hosts with the same name): this entry is skipped.", m.Managed, host)
		return
	}
	if !opsReady(p, it, re, seen, key) {
		return
	}
	switch {
	case !validManaged(m.Managed):
		it.add(SeverityBlocking, "invalid_input", "managed must be http, tcp or passive.")
		return
	case host == "":
		it.add(SeverityBlocking, "invalid_input", "A default check (managed) needs its host.")
		return
	case p.Names.hostAmbiguous(host, m.HostKey):
		it.add(SeverityWarning, "managed_monitor_ambiguous",
			"npme has more than one host named %q: this default check is skipped (rename one of the hosts to import it).", host)
		return
	}
	hostID, pending, ok := p.Names.hostRef(host, m.HostKey)
	if !ok {
		p.Ref(it, KindHost, host) // adds reference_missing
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

// docCheckFrom returns m with check_from in its document form: {mode, instances} with instance names (local stays
// local), so a document can be moved to another controller.
func docCheckFrom(m map[string]any) map[string]any {
	cf, ok := m["check_from"].(map[string]any)
	if !ok {
		return m
	}
	out := maps.Clone(m)
	doc := map[string]any{"mode": cf["mode"]}
	if names, ok := cf["instance_names"].([]any); ok && len(names) > 0 {
		doc["instances"] = names
	}
	out["check_from"] = doc
	return out
}

// docMulti reports whether a document monitor checks from other instances (check_from mode selected or all).
func docMulti(body map[string]any) bool {
	cf, _ := body["check_from"].(map[string]any)
	mode, _ := cf["mode"].(string)
	return mode != "" && mode != "local"
}

// checkFromInstances returns the instance names of a document monitor's check_from.
func checkFromInstances(body map[string]any) []string {
	cf, _ := body["check_from"].(map[string]any)
	list, _ := cf["instances"].([]any)
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// planInstances returns the IDs and names of the fleet instances when a document monitor checks from listed
// instances and this instance is a fleet controller with instances the caller can see; nil otherwise
// (create-uptime-monitor and update-uptime-monitor then answer for the instances themselves). role is the fleet role
// of this instance when a document monitor checks from other instances ("" when it is not needed or cannot be read).
func planInstances(ctx context.Context, p *Planner, monitors []Monitor) (map[string]bool, string, error) {
	need := false
	for _, m := range monitors {
		need = need || docMulti(m.Body)
		for _, name := range checkFromInstances(m.Body) {
			need = need || name != "local"
		}
	}
	if !need {
		return nil, "", nil
	}
	var out struct {
		Role      string `json:"role"`
		Instances []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"instances"`
	}
	var re *RESTError
	if err := p.REST.Call(ctx, "list-fleet-instances", nil, nil, &out); errors.As(err, &re) {
		return nil, "", nil
	} else if err != nil {
		return nil, "", err
	}
	if out.Role != "controller" || len(out.Instances) == 0 { // a caller without global scopes sees no instances
		return nil, out.Role, nil
	}
	known := map[string]bool{}
	for _, i := range out.Instances {
		known[i.ID], known[i.Name] = true, true
	}
	return known, out.Role, nil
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

// opsHostID resolves a host name (and host_key key, see Names.hostRef) to its ID ("" for no host).
func opsHostID(n *Names, host, key string) (string, error) {
	if host == "" {
		return "", nil
	}
	if id, found := n.hostByKey(host, key); found {
		return id, nil
	}
	ids, err := opsResolve(n, KindHost, []string{host})
	if err != nil {
		return "", err
	}
	return ids[0], nil
}

// opsStr0 returns *s, "" for nil.
func opsStr0(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// opsList0 returns *l, nil for nil.
func opsList0(l *[]string) []string {
	if l == nil {
		return nil
	}
	return *l
}
