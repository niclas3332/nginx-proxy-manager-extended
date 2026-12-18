package configdoc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
)

// The hosting sections: sites (stage 1), apps (stage 1) and git sources (stage 3). Files and versions are never part
// of the document (backups move them). No secret leaves npme: release and git tokens, deploy keys, webhook secrets
// and secret app variables are write-only in REST and never exported.

// restSkip turns a problem answer of a list operation into a line in Skipped (whole exports only); other errors are
// returned.
func restSkip(e *Exporter, d *Doc, section, op string, err error) error {
	var re *RESTError
	if !errors.As(err, &re) {
		return fmt.Errorf("config export: %s: %w", op, err)
	}
	if e.HostID == "" {
		d.Skipped = append(d.Skipped, fmt.Sprintf("section %s: not exported (%s)", section, re.Code))
	}
	return nil
}

// hostTarget is the site or app name of the host of a single-host export ("" when it is not a host of that kind).
func hostTarget(d *Doc, kind string) string {
	for _, h := range d.Hosts {
		if kind == KindSite && h.Site != nil {
			return h.Site.Site
		}
		if kind == KindApp && h.App != nil {
			return h.App.App
		}
	}
	return ""
}

// itemOf blocks a second document object of the same kind and name; seen records the names.
func itemOf(p *Planner, seen map[string]bool, kind, name string) *Item {
	it := p.Item(kind, name)
	if seen[name] {
		it.add(SeverityBlocking, "duplicate_name", "Another %s of this document has the name %q.", Label(kind), name)
	}
	seen[name] = true
	return it
}

// restBlock adds a problem answer as a blocking message; other errors are returned.
func restBlock(it *Item, op string, err error) error {
	var re *RESTError
	if errors.As(err, &re) {
		it.add(SeverityBlocking, re.Code, "%s", re.Detail)
		return nil
	}
	return fmt.Errorf("config import: %s: %w", op, err)
}

// createdID reads the ID of the object a create operation answered with (field key of the answer).
func createdID(raw json.RawMessage, key string) (string, error) {
	var out map[string]json.RawMessage
	var obj struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || json.Unmarshal(out[key], &obj) != nil || obj.ID == "" {
		return "", fmt.Errorf("config import: the answer has no %s ID", key)
	}
	return obj.ID, nil
}

// ---- sites ----

const (
	opUpdateSite = "update-site"
	opPutRelease = "put-site-release-source"
)

// releaseSource reads the release source of a site as the body of put-site-release-source (without the token) and
// whether a token is stored; has is false when the site has none.
func releaseSource(ctx context.Context, r REST, siteID string) (body map[string]any, tokenSet, has bool, err error) {
	var out struct {
		ReleaseSource map[string]any `json:"release_source"`
	}
	err = r.Call(ctx, "get-site-release-source", map[string]string{"id": siteID}, nil, &out)
	if re := (*RESTError)(nil); errors.As(err, &re) && re.Status == 404 {
		return nil, false, false, nil
	}
	if err != nil {
		return nil, false, false, err
	}
	return strip(r, opPutRelease, out.ReleaseSource), out.ReleaseSource["token_set"] == true, true, nil
}

// exportSites adds every site the caller can read with its release source (token_set: true when a token is stored,
// never the token). A single-host export adds only the site of a site host.
func exportSites(ctx context.Context, e *Exporter, d *Doc) error {
	only := ""
	if e.HostID != "" {
		if only = hostTarget(d, KindSite); only == "" {
			return nil
		}
	}
	var out struct {
		Sites []map[string]any `json:"sites"`
	}
	if err := e.REST.Call(ctx, "list-sites", nil, nil, &out); err != nil {
		return restSkip(e, d, "sites", "list-sites", err)
	}
	for _, s := range out.Sites {
		name, _ := s["name"].(string)
		id, _ := s["id"].(string)
		if only != "" && name != only {
			continue
		}
		site := Site{Name: name, Body: e.Strip(opUpdateSite, s)}
		delete(site.Body, "name")
		if s["release"] != nil {
			rs, tokenSet, has, err := releaseSource(ctx, e.REST, id)
			if err != nil {
				return fmt.Errorf("config export: release source of site %q: %w", name, err)
			}
			if has {
				if tokenSet {
					rs["token_set"] = true
				}
				site.ReleaseSource = rs
			}
		}
		d.Sites = append(d.Sites, site)
	}
	return nil
}

// releaseBody is the release source of the document as the body of put-site-release-source: token_set is only a
// note of the export.
func releaseBody(rs map[string]any) (body map[string]any, tokenSet bool) {
	body = maps.Clone(rs)
	tokenSet = body["token_set"] == true
	delete(body, "token_set")
	return body, tokenSet
}

// planSites matches sites by name: create-site or update-site, then put-site-release-source. A release source the
// document leaves out stays as it is; one with token_set but without token and no token stored in npme gets the
// warning secret_missing.
func planSites(ctx context.Context, p *Planner, d Doc) error {
	seen := map[string]bool{}
	for _, s := range d.Sites {
		name := strings.TrimSpace(s.Name)
		it := itemOf(p, seen, KindSite, name)
		if it.blocked() {
			continue
		}
		body := maps.Clone(s.Body)
		if body == nil {
			body = map[string]any{}
		}
		var rs map[string]any
		var rsToken bool
		if s.ReleaseSource != nil {
			rs, rsToken = releaseBody(s.ReleaseSource)
		}
		noToken := func(stored bool) {
			if rsToken && rs["token"] == nil && !stored {
				it.add(SeverityWarning, "secret_missing",
					"The release source had a GitHub token, and the document has none: set the token in npme (site → GitHub release) or add token to the document.")
			}
		}

		id, _, _ := p.Names.ID(KindSite, name)
		if id == "" {
			it.Status = StatusNew
			p.Names.AddPending(KindSite, name)
			params := map[string]string{"id": ""} // the ID of the new site, set when it is created
			p.Queue(it, "create-site", nil, Merge(body, map[string]any{"name": name}), func(raw json.RawMessage) error {
				id, err := createdID(raw, "site")
				if err == nil {
					p.Names.Add(KindSite, id, name)
					params["id"] = id
				}
				return err
			})
			if rs != nil {
				noToken(false)
				p.Queue(it, opPutRelease, params, rs, nil)
			}
			continue
		}

		it.ExistingID = id
		var got struct {
			Site map[string]any `json:"site"`
		}
		if err := p.REST.Call(ctx, "get-site", map[string]string{"id": id}, nil, &got); err != nil {
			if err := restBlock(it, "get-site", err); err != nil {
				return err
			}
			continue
		}
		current := strip(p.REST, opUpdateSite, got.Site)
		delete(current, "name")
		if !p.Same(opUpdateSite, current, body) {
			it.Status = StatusUpdate
			p.Queue(it, opUpdateSite, map[string]string{"id": id}, Merge(Merge(current, body), map[string]any{"name": name}), nil)
		}
		if rs == nil {
			continue
		}
		stored, tokenSet, has, err := releaseSource(ctx, p.REST, id)
		if err != nil {
			if err := restBlock(it, "get-site-release-source", err); err != nil {
				return err
			}
			continue
		}
		if !has || !p.Same(opPutRelease, stored, rs) {
			it.Status = StatusUpdate
			noToken(tokenSet)
			p.Queue(it, opPutRelease, map[string]string{"id": id}, Merge(stored, rs), nil)
		}
	}
	return nil
}

// ---- apps ----

const opUpdateApp = "update-app"

// exportApps adds every app the caller can read with its environment; secret variables are exported without value.
// A single-host export adds only the app of an app host.
func exportApps(ctx context.Context, e *Exporter, d *Doc) error {
	only := ""
	if e.HostID != "" {
		if only = hostTarget(d, KindApp); only == "" {
			return nil
		}
	}
	var out struct {
		Apps []map[string]any `json:"apps"`
	}
	if err := e.REST.Call(ctx, "list-apps", nil, nil, &out); err != nil {
		return restSkip(e, d, "apps", "list-apps", err)
	}
	for _, a := range out.Apps {
		name, _ := a["name"].(string)
		if only != "" && name != only {
			continue
		}
		app := App{Name: name, Body: e.Strip(opUpdateApp, a)}
		delete(app.Body, "name")
		env, err := storedEnv(a)
		if err != nil {
			return fmt.Errorf("config export: app %q: %w", name, err)
		}
		for _, v := range env {
			x := AppEnv{Name: v.Name, Secret: v.Secret, Preview: v.Preview}
			if !v.Secret {
				x.Value = &v.Value
			}
			app.Env = append(app.Env, x)
		}
		d.Apps = append(d.Apps, app)
	}
	return nil
}

type envVar struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Secret  bool   `json:"secret"`
	Preview bool   `json:"preview"`
}

// storedEnv reads the env of an app answer (secret values are empty).
func storedEnv(app map[string]any) ([]envVar, error) {
	var env []envVar
	b, err := json.Marshal(app["env"])
	if err == nil {
		err = json.Unmarshal(b, &env)
	}
	return env, err
}

// sameEnv reports whether the document variables equal the stored ones (a secret value in the document is always a
// change: the stored one cannot be read).
func sameEnv(stored []envVar, doc []AppEnv) bool {
	if len(stored) != len(doc) {
		return false
	}
	for i, v := range doc {
		s := stored[i]
		if s.Name != v.Name || s.Secret != v.Secret || s.Preview != v.Preview {
			return false
		}
		if v.Secret && v.Value != nil || !v.Secret && (v.Value == nil || *v.Value != s.Value) {
			return false
		}
	}
	return true
}

// appsAvailable asks get-apps-system whether apps can run; a problem answer is returned as a *RESTError.
func appsAvailable(ctx context.Context, r REST) (bool, string, error) {
	var out struct {
		Available bool   `json:"available"`
		Enabled   bool   `json:"enabled"`
		Reason    string `json:"reason"`
	}
	if err := r.Call(ctx, "get-apps-system", nil, nil, &out); err != nil {
		return false, "", err
	}
	reason := "apps are turned off (NPME_APPS=off)"
	if out.Enabled {
		reason = out.Reason
	}
	return out.Available, reason, nil
}

// planApps matches apps by name: create-app or update-app, then put-app-env when the document has env (a secret
// variable without value keeps its stored value). Without apps mode every app is blocked apps_disabled, and so is
// every reference to it (app hosts, git sources).
func planApps(ctx context.Context, p *Planner, d Doc) error {
	if len(d.Apps) == 0 {
		return nil
	}
	available, reason, err := appsAvailable(ctx, p.REST)
	var re *RESTError
	if err != nil && !errors.As(err, &re) {
		return fmt.Errorf("config import: get-apps-system: %w", err)
	}
	seen := map[string]bool{}
	for _, a := range d.Apps {
		name := strings.TrimSpace(a.Name)
		it := itemOf(p, seen, KindApp, name)
		switch {
		case re != nil:
			it.add(SeverityBlocking, re.Code, "%s", re.Detail)
		case !available:
			it.add(SeverityBlocking, "apps_disabled", "Apps cannot run on this instance: %s.", strings.TrimSuffix(reason, "."))
		}
		if it.blocked() {
			p.Names.Block(KindApp, name)
			continue
		}
		body := maps.Clone(a.Body)
		if body == nil {
			body = map[string]any{}
		}
		vars := make([]map[string]any, 0, len(a.Env))
		for _, v := range a.Env {
			x := map[string]any{"name": v.Name, "secret": v.Secret, "preview": v.Preview}
			if v.Value != nil {
				x["value"] = *v.Value
			}
			vars = append(vars, x)
		}
		envBody := map[string]any{"vars": vars}
		// variables without value: a secret keeps the stored value of its name, anything else is an error
		missing := func(stored []envVar) {
			for _, v := range a.Env {
				if v.Value != nil {
					continue
				}
				kept := v.Secret && containsSecret(stored, v.Name)
				if !kept {
					code, text := "invalid", "Variable %s has no value."
					if v.Secret {
						code, text = "secret_missing", "The secret variable %s has no value in the document and none in npme: add value to the document."
					}
					it.add(SeverityBlocking, code, text, v.Name)
				}
			}
		}

		id, _, _ := p.Names.ID(KindApp, name)
		if id == "" {
			it.Status = StatusNew
			missing(nil)
			p.Names.AddPending(KindApp, name)
			params := map[string]string{"id": ""} // the ID of the new app, set when it is created
			p.Queue(it, "create-app", nil, Merge(body, map[string]any{"name": name}), func(raw json.RawMessage) error {
				id, err := createdID(raw, "app")
				if err == nil {
					p.Names.Add(KindApp, id, name)
					params["id"] = id
				}
				return err
			})
			if len(a.Env) > 0 {
				p.Queue(it, "put-app-env", params, envBody, nil)
			}
			continue
		}

		it.ExistingID = id
		var got struct {
			App map[string]any `json:"app"`
		}
		if err := p.REST.Call(ctx, "get-app", map[string]string{"id": id}, nil, &got); err != nil {
			if err := restBlock(it, "get-app", err); err != nil {
				return err
			}
			continue
		}
		current := strip(p.REST, opUpdateApp, got.App)
		delete(current, "name")
		if !p.Same(opUpdateApp, current, body) {
			it.Status = StatusUpdate
			p.Queue(it, opUpdateApp, map[string]string{"id": id}, Merge(Merge(current, body), map[string]any{"name": name}), nil)
		}
		if len(a.Env) == 0 {
			continue
		}
		stored, err := storedEnv(got.App)
		if err != nil {
			return fmt.Errorf("config import: app %q: %w", name, err)
		}
		if !sameEnv(stored, a.Env) {
			it.Status = StatusUpdate
			missing(stored)
			p.Queue(it, "put-app-env", map[string]string{"id": id}, envBody, nil)
		}
	}
	return nil
}

func containsSecret(env []envVar, name string) bool {
	for _, v := range env {
		if v.Name == name && v.Secret {
			return true
		}
	}
	return false
}

// ---- git sources ----

const opUpdateGit = "update-git-source"

// gitBody reduces a git source answer to the body of update-git-source without the target and without secrets: the
// webhook as a flag, secret build variables without value.
func gitBody(r REST, src map[string]any) map[string]any {
	body := strip(r, opUpdateGit, src)
	delete(body, "target_kind")
	delete(body, "target_id")
	if w, ok := body["webhook"].(map[string]any); ok {
		body["webhook"] = w["enabled"] == true
	}
	if env, ok := body["build_env"].([]any); ok {
		for _, x := range env {
			if v, ok := x.(map[string]any); ok && v["secret"] == true {
				delete(v, "value")
			}
		}
	}
	return body
}

// listGitSources returns the stored sources by "<target kind>/<target id>".
func listGitSources(ctx context.Context, r REST) (map[string]map[string]any, error) {
	var out struct {
		Sources []map[string]any `json:"sources"`
	}
	if err := r.Call(ctx, "list-git-sources", nil, nil, &out); err != nil {
		return nil, err
	}
	m := make(map[string]map[string]any, len(out.Sources))
	for _, s := range out.Sources {
		kind, _ := s["target_kind"].(string)
		id, _ := s["target_id"].(string)
		m[kind+"/"+id] = s
	}
	return m, nil
}

// exportGit adds every git source whose target the caller can read (not part of a single-host export).
func exportGit(ctx context.Context, e *Exporter, d *Doc) error {
	if e.HostID != "" {
		return nil
	}
	var out struct {
		Sources []map[string]any `json:"sources"`
	}
	if err := e.REST.Call(ctx, "list-git-sources", nil, nil, &out); err != nil {
		return restSkip(e, d, "git_sources", "list-git-sources", err)
	}
	for _, s := range out.Sources {
		kind, _ := s["target_kind"].(string)
		name, _ := s["target_name"].(string)
		d.GitSources = append(d.GitSources, GitSource{Target: GitTarget{Kind: kind, Name: name}, Body: gitBody(e.REST, s)})
	}
	return nil
}

// gitAuth returns auth.kind of a body and whether it carries a token.
func gitAuth(body map[string]any) (kind string, token bool) {
	auth, _ := body["auth"].(map[string]any)
	kind, _ = auth["kind"].(string)
	return kind, auth["token"] != nil
}

// planGit matches git sources by target (one source per site or app): create-git-source or update-git-source. A new
// deploy key (auth ssh_key) is a warning deploy_key_new; the import result holds its public key. A webhook turned on
// is a warning webhook_secret_new (its secret is never part of an import). Token auth without a token in the
// document or in npme is blocked secret_missing.
func planGit(ctx context.Context, p *Planner, d Doc) error {
	if len(d.GitSources) == 0 {
		return nil
	}
	stored, err := listGitSources(ctx, p.REST)
	if err != nil {
		return fmt.Errorf("config import: list-git-sources: %w", err)
	}
	seen := map[string]bool{}
	for _, g := range d.GitSources {
		kind, name := g.Target.Kind, strings.TrimSpace(g.Target.Name)
		it := itemOf(p, seen, KindGitSource, kind+"/"+name)
		targetKind := map[string]string{"site": KindSite, "app": KindApp}[kind]
		if targetKind == "" {
			it.add(SeverityBlocking, "invalid", "target.kind must be site or app.")
		}
		if it.blocked() {
			continue
		}
		id := p.Ref(it, targetKind, name)
		if it.blocked() {
			continue
		}
		body := maps.Clone(g.Body)
		if body == nil {
			body = map[string]any{}
		}
		delete(body, "target_kind")
		delete(body, "target_id")
		authKind, hasToken := gitAuth(body)
		webhook, _ := body["webhook"].(bool)

		var params map[string]string
		op := "create-git-source"
		var oldAuth string
		oldWebhook, tokenSet := false, false
		if src := stored[kind+"/"+id]; id != "" && src != nil {
			srcID, _ := src["id"].(string)
			it.ExistingID = srcID
			current := gitBody(p.REST, src)
			if p.Same(opUpdateGit, current, body) {
				continue
			}
			it.Status = StatusUpdate
			oldAuth, _ = gitAuth(current)
			oldWebhook, _ = current["webhook"].(bool)
			tokenSet = src["token_set"] == true
			op, params, body = opUpdateGit, map[string]string{"id": srcID}, Merge(current, body)
		} else {
			it.Status = StatusNew
			body = Merge(body, map[string]any{"target_kind": kind, "target_id": name})
		}
		if authKind == "token" && !hasToken && (oldAuth != "token" || !tokenSet) {
			it.add(SeverityBlocking, "secret_missing",
				"Token auth needs a token: add auth.token to the document, or set the token on the Git tab first.")
		}
		if webhook && !oldWebhook {
			it.add(SeverityWarning, "webhook_secret_new", "Rotate the webhook secret on the Git tab and set it in the repository.")
		}
		var then func(json.RawMessage) error
		if authKind == "ssh_key" && oldAuth != "ssh_key" {
			it.add(SeverityWarning, "deploy_key_new",
				"npme creates a deploy key for this source: add it to the repository (the import result and the Git tab show it).")
			then = func(raw json.RawMessage) error {
				var out struct {
					Source struct {
						PublicKey string `json:"public_key"`
					} `json:"source"`
				}
				if err := json.Unmarshal(raw, &out); err != nil || out.Source.PublicKey == "" {
					return nil // the source is stored; the Git tab shows the key
				}
				for i := range it.Messages {
					if it.Messages[i].Code == "deploy_key_new" {
						it.Messages[i].Text = "Add this deploy key to the repository: " + out.Source.PublicKey
					}
				}
				return nil
			}
		}
		p.Queue(it, op, params, body, then)
	}
	return nil
}
