package configdoc

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// settingOps are the settings of the settings section: key → GET and PUT operation. The admin port access is never
// exported or imported (an import could lock the admin out).
var settingOps = []struct{ key, get, update string }{
	{"analytics", "get-analytics-settings", "update-analytics-settings"},
	{"notifications", "get-notification-settings", "update-notification-settings"},
	{"uptime", "get-uptime-settings", "update-uptime-settings"},
	{"errors", "get-error-settings", "update-error-settings"},
	{"scanner", "get-scanner-settings", "update-scanner-settings"},
	{"security", "get-security-settings", "update-security-settings"},
	{"backups", "get-backup-settings", "update-backup-settings"},
	{"apps", "get-apps-settings", "update-apps-settings"},
	{"builds", "get-build-settings", "update-build-settings"},
	{"crowdsec", "get-crowdsec-settings", "update-crowdsec-settings"},
	{"oauth", "get-oauth-settings", "update-oauth-settings"},
	{"oidc", "get-oidc-settings", "update-oidc-settings"},
}

// exportSettings adds every setting the caller can read; a GET that answers with a problem (403 without the read
// scope, or a feature that is unavailable) is a line in Skipped. Not part of a single-host export.
func exportSettings(ctx context.Context, e *Exporter, d *Doc) error {
	if e.HostID != "" {
		return nil
	}
	for _, s := range settingOps {
		var obj map[string]any
		err := e.REST.Call(ctx, s.get, nil, nil, &obj)
		if re := (*RESTError)(nil); errors.As(err, &re) {
			d.Skipped = append(d.Skipped, fmt.Sprintf("setting %s: not exported (%s)", s.key, re.Code))
			continue
		}
		if err != nil {
			return fmt.Errorf("config export: %s: %w", s.get, err)
		}
		if d.Settings == nil {
			d.Settings = map[string]map[string]any{}
		}
		d.Settings[s.key] = e.Strip(s.update, obj)
	}
	return nil
}

// planSettings plans one item per setting of the document (kind setting, status update or unchanged). A field the
// document leaves out keeps its stored value; secrets (crowdsec key, oidc client_secret) are sent only when the
// document has them.
func planSettings(ctx context.Context, p *Planner, d Doc) error {
	keys := slices.Sorted(maps.Keys(d.Settings))
	slices.SortStableFunc(keys, func(a, b string) int { return settingIndex(a) - settingIndex(b) })
	for _, key := range keys {
		doc := d.Settings[key]
		it := p.Item(KindSetting, key)
		i := settingIndex(key)
		if i == len(settingOps) {
			if key == "admin-port" || key == "admin_port" {
				it.add(SeverityBlocking, "unknown_setting",
					"The admin port access is never imported (an import could lock you out): change it in npme.")
			} else {
				it.add(SeverityBlocking, "unknown_setting", "There is no setting %q; known settings: %s.", key, settingKeys())
			}
			continue
		}
		op := settingOps[i]
		var cur map[string]any
		err := p.REST.Call(ctx, op.get, nil, nil, &cur)
		if re := (*RESTError)(nil); errors.As(err, &re) {
			it.add(SeverityBlocking, re.Code, "%s", re.Detail)
			continue
		}
		if err != nil {
			return fmt.Errorf("config import: %s: %w", op.get, err)
		}
		current := strip(p.REST, op.update, cur)
		if p.Same(op.update, current, doc) {
			it.Status = StatusUnchanged
			continue
		}
		it.Status = StatusUpdate
		body := Merge(current, doc)
		enabled, _ := body["enabled"].(bool)
		switch key {
		case "crowdsec":
			if enabled && cur["key_set"] != true && !hasText(doc["key"]) {
				it.add(SeverityBlocking, "secret_missing",
					"CrowdSec is on in the document but npme has no bouncer key: add key to this setting or set the key in npme first.")
			}
			if hasText(body["machine_id"]) && cur["machine_password_set"] != true && !hasText(doc["machine_password"]) {
				it.add(SeverityBlocking, "secret_missing",
					"The document sets a CrowdSec machine_id but npme has no machine password: add machine_password to this setting or set it in npme first.")
			}
			if prov, _ := body["captcha_provider"].(string); prov != "" && prov != "none" && cur["captcha_secret_set"] != true && !hasText(doc["captcha_secret"]) {
				it.add(SeverityBlocking, "secret_missing",
					"The document sets a captcha provider but npme has no captcha secret: add captcha_secret to this setting or set it in npme first.")
			}
		case "oidc":
			if old, _ := cur["issuer"].(string); old != "" && doc["issuer"] != nil && doc["issuer"] != old {
				it.add(SeverityWarning, "oidc_issuer_change",
					"The import changes the OIDC issuer: identities linked at the old issuer are deleted.")
			}
			if enabled && cur["client_secret_set"] != true && doc["client_secret"] == nil {
				it.add(SeverityWarning, "secret_missing",
					"npme has no OIDC client secret and the document has none: sign-in works only with a public client (PKCE).")
			}
		}
		p.Queue(it, op.update, nil, body, nil)
	}
	return nil
}

// settingIndex is the position of key in settingOps, len(settingOps) for an unknown key.
func settingIndex(key string) int {
	i := slices.IndexFunc(settingOps, func(s struct{ key, get, update string }) bool { return s.key == key })
	if i < 0 {
		return len(settingOps)
	}
	return i
}

func settingKeys() string {
	keys := make([]string, 0, len(settingOps))
	for _, s := range settingOps {
		keys = append(keys, s.key)
	}
	return strings.Join(keys, ", ")
}

func hasText(v any) bool {
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) != ""
}
