package configdoc

import (
	"context"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

// A document without security_headers (v1, or v2 without the field) keeps the stored preset; none clears it.
func TestImportKeepsSecurityHeaders(t *testing.T) {
	cur := Current{Names: NewNames(), Hosts: []hosts.Host{{ID: idHostShop, Name: "shop", Kind: hosts.KindProxy, Enabled: true,
		Domains: []string{"shop.example.com"}, Proxy: &hosts.ProxyConfig{Scheme: "http", Host: "app", Port: 8080},
		Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"}, SecurityHeaders: hosts.SecurityHeadersStrict}}}
	host := "hosts:\n  - name: shop\n    kind: proxy\n    domains: [shop.example.com]\n" +
		"    proxy: {scheme: http, forward_host: app, forward_port: 8080}\n    network: {mode: everyone}\n"
	for _, c := range []struct{ name, doc, status, want string }{
		{"v1", "apiVersion: npme/v1\nkind: Config\n" + host, StatusUnchanged, hosts.SecurityHeadersStrict},
		{"v2", "apiVersion: npme/v2\nkind: Config\n" + host, StatusUnchanged, hosts.SecurityHeadersStrict},
		{"none", "apiVersion: npme/v2\nkind: Config\n" + host + "    security_headers: none\n", StatusUpdate, ""},
	} {
		d, err := Parse([]byte(c.doc))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		plan, ch, err := BuildPlan(d, cur)
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Items) != 1 || plan.Items[0].Status != c.status {
			t.Fatalf("%s: %+v", c.name, plan.Items)
		}
		if c.status == StatusUpdate && (len(ch.Batch.Update.Hosts) != 1 || ch.Batch.Update.Hosts[0].SecurityHeaders != c.want) {
			t.Fatalf("%s: updates %+v", c.name, ch.Batch.Update.Hosts)
		}
	}
}

// A new SSH source warns that npme creates a deploy key: the dry run without a key (the key of a dry run is never
// stored), the import with the public key of the stored source.
func TestGitSourceNewKeyWarning(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTheTest"
	var created map[string]any
	r := &fakeREST{ops: map[string]func(map[string]string, any) (any, error){
		"list-sites": func(map[string]string, any) (any, error) {
			return map[string]any{"sites": []map[string]string{{"id": "site-docs", "name": "docs"}}}, nil
		},
		"list-git-sources": func(map[string]string, any) (any, error) { return map[string]any{"sources": []any{}}, nil },
		"create-git-source": func(params map[string]string, body any) (any, error) {
			if params["dry_run"] == "true" {
				return map[string]any{"source": map[string]any{"public_key": "ssh-ed25519 AAAAdryRunKeyNeverStored"}}, nil
			}
			created = body.(map[string]any)
			return map[string]any{"source": map[string]any{"id": "src-1", "public_key": key}, "public_key": key}, nil
		},
	}}
	d := Doc{APIVersion: APIVersion, Kind: KindConfig, GitSources: []GitSource{{Target: GitTarget{Kind: "site", Name: "docs"},
		Body: map[string]any{"repo_url": "git@git.example.test:octo-org/docs.git", "auth": map[string]any{"kind": "ssh_key"}}}}}
	warning := func(res Result) string {
		t.Helper()
		if len(res.Plan.Items) != 1 || res.Plan.Items[0].Kind != KindGitSource || res.Plan.Items[0].Status != StatusNew {
			t.Fatalf("items %+v", res.Plan.Items)
		}
		for _, m := range res.Plan.Items[0].Messages {
			if m.Code == "deploy_key_new" && m.Severity == SeverityWarning {
				return m.Text
			}
		}
		t.Fatalf("no deploy_key_new warning: %+v", res.Plan.Items[0].Messages)
		return ""
	}
	ctx := context.Background()
	res, err := ImportV2(ctx, nil, nil, r, proxy.Actor{}, d, true)
	if err != nil {
		t.Fatal(err)
	}
	if text := warning(res); strings.Contains(text, "ssh-ed25519") {
		t.Fatalf("dry run shows a key: %q", text)
	}
	res, err = ImportV2(ctx, nil, nil, r, proxy.Actor{}, d, false)
	if err != nil {
		t.Fatal(err)
	}
	if text := warning(res); !strings.Contains(text, key) {
		t.Fatalf("import: %q", text)
	}
	if created["target_kind"] != "site" || created["target_id"] != "docs" {
		t.Fatalf("create body %v", created)
	}
}
