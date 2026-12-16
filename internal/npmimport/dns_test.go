package npmimport

import (
	"maps"
	"slices"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs/dnscatalog"
)

func TestMapDNS(t *testing.T) {
	t.Run("table drift", func(t *testing.T) {
		if len(npmPlugins) != 91 {
			t.Fatalf("npmPlugins has %d ids, want 91", len(npmPlugins))
		}
		var all []string
		for id, pm := range dnsPlugins {
			all = append(all, id)
			if id == "dnsmulti" {
				continue
			}
			p, ok := dnscatalog.Get(pm.code)
			if !ok {
				t.Errorf("%s: lego provider %q not in dnscatalog", id, pm.code)
				continue
			}
			for _, f := range slices.Concat(slices.Collect(maps.Values(pm.fields)), pm.extra) {
				if !p.HasField(f) {
					t.Errorf("%s: lego provider %q has no field %s", id, pm.code, f)
				}
			}
		}
		for _, id := range npmUnmapped {
			if _, ok := dnsPlugins[id]; ok {
				t.Errorf("%s is mapped and unmapped", id)
			}
			all = append(all, id)
		}
		slices.Sort(all)
		if !slices.Equal(all, npmPlugins) {
			t.Fatalf("mapped + unmapped = %v\nwant %v", all, npmPlugins)
		}
	})

	cases := []struct {
		name, plugin, creds string
		want                DNSMapping
	}{
		{"cloudflare token", "cloudflare", "# Cloudflare API token\ndns_cloudflare_api_token = \"tok-1\"\n",
			DNSMapping{Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "tok-1"}}},
		{"cloudflare global key", "cloudflare", "dns_cloudflare_email = a@example.test\ndns_cloudflare_api_key = 'key-1'\n",
			DNSMapping{Provider: "cloudflare", Values: map[string]string{"CF_API_EMAIL": "a@example.test", "CF_API_KEY": "key-1"}}},
		{"rfc2136", "rfc2136", "dns_rfc2136_server=192.0.2.53\ndns_rfc2136_name=k.\ndns_rfc2136_secret=s\ndns_rfc2136_algorithm=HMAC-SHA512\n",
			DNSMapping{Provider: "rfc2136", Values: map[string]string{
				"DNSUPDATE_NAMESERVER": "192.0.2.53:53", "DNSUPDATE_TSIG_KEY": "k.", "DNSUPDATE_TSIG_SECRET": "s",
				"DNSUPDATE_TSIG_ALGORITHM": "hmac-sha512."}}},
		{"azure", "azure", "dns_azure_sp_client_id = c\ndns_azure_sp_client_secret = s\ndns_azure_tenant_id = t\n" +
			"dns_azure_zone1 = example.test:/subscriptions/sub-1/resourceGroups/rg-1\n",
			DNSMapping{Provider: "azuredns", Values: map[string]string{
				"AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": "s", "AZURE_TENANT_ID": "t",
				"AZURE_SUBSCRIPTION_ID": "sub-1", "AZURE_RESOURCE_GROUP": "rg-1"}}},
		{"route53", "route53", "[default]\naws_access_key_id=AKID\naws_secret_access_key=secret\n",
			DNSMapping{Provider: "route53", Values: map[string]string{
				"AWS_ACCESS_KEY_ID": "AKID", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_REGION": "us-east-1"}}},
		{"dnsmulti", "dnsmulti", "dns_multi_provider = dreamhost\nDREAMHOST_API_KEY = k\n",
			DNSMapping{Provider: "dreamhost", Values: map[string]string{"DREAMHOST_API_KEY": "k"}}},
		{"ionos", "ionos", "dns_ionos_prefix = p\ndns_ionos_secret = s\n",
			DNSMapping{Provider: "ionos", Values: map[string]string{"IONOS_API_KEY": "p.s"}}},
		{"google", "google", `{"type":"service_account","project_id":"proj-1"}`,
			DNSMapping{Provider: "gcloud", Values: map[string]string{
				"GCE_SERVICE_ACCOUNT": `{"type":"service_account","project_id":"proj-1"}`, "GCE_PROJECT": "proj-1"}}},
		{"rfc2136 md5", "rfc2136", "dns_rfc2136_server=192.0.2.53\ndns_rfc2136_port=5353\ndns_rfc2136_name=k.\ndns_rfc2136_secret=s\ndns_rfc2136_algorithm=HMAC-MD5\n",
			DNSMapping{Provider: "rfc2136", Values: map[string]string{
				"DNSUPDATE_NAMESERVER": "192.0.2.53:5353", "DNSUPDATE_TSIG_KEY": "k.", "DNSUPDATE_TSIG_SECRET": "s",
				"DNSUPDATE_TSIG_ALGORITHM": "hmac-md5.sig-alg.reg.int."}}},
		{"cloudflare token and key", "cloudflare", "dns_cloudflare_api_token = tok-1\ndns_cloudflare_email = a@example.test\ndns_cloudflare_api_key = key-1\n",
			DNSMapping{Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "tok-1"},
				Dropped: []string{"dns_cloudflare_api_key", "dns_cloudflare_email"}}},
		{"gandi token and key", "gandi", "dns_gandi_api_key = key-1\ndns_gandi_token = pat-1\n",
			DNSMapping{Provider: "gandiv5", Values: map[string]string{"GANDIV5_PERSONAL_ACCESS_TOKEN": "pat-1"},
				Dropped: []string{"dns_gandi_api_key"}}},
		{"linode dropped key", "linode", "dns_linode_key = k\ndns_linode_version = 4\n",
			DNSMapping{Provider: "linode", Values: map[string]string{"LINODE_TOKEN": "k"}, Dropped: []string{"dns_linode_version"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := MapDNS(c.plugin, c.creds)
			if !ok {
				t.Fatal("not ok")
			}
			if got.Provider != c.want.Provider || !maps.Equal(got.Values, c.want.Values) || !slices.Equal(got.Dropped, c.want.Dropped) {
				t.Fatalf("got %+v\nwant %+v", got, c.want)
			}
			p, _ := dnscatalog.Get(got.Provider)
			for f := range got.Values {
				if !p.HasField(f) {
					t.Errorf("lego provider %q has no field %s", got.Provider, f)
				}
			}
		})
	}

	for _, c := range []struct{ plugin, creds string }{
		{"strato", "dns_strato_username = u\ndns_strato_password = p\n"},
		{"nope", "key = v\n"},
		{"cloudflare", "# dns_cloudflare_api_token = x\n; comment\n"},
	} {
		if m, ok := MapDNS(c.plugin, c.creds); ok {
			t.Errorf("%s: ok with %+v, want not ok", c.plugin, m)
		}
	}
}

func TestParseINI(t *testing.T) {
	for _, c := range []struct {
		name, text string
		want       []iniPair
	}{
		{"crlf", "a = 1\r\nb=2\r\n", []iniPair{{"a", "1"}, {"b", "2"}}},
		{"bom", "\xef\xbb\xbfdns_x_token = t\n", []iniPair{{"dns_x_token", "t"}}},
		{"inline comment", "a = v1 # note\nb = 'v 2' ; note\nc = p#ss\n", []iniPair{{"a", "v1"}, {"b", "v 2"}, {"c", "p#ss"}}},
		{"prefix", "certbot_dns_x:dns_x_key = k\n", []iniPair{{"dns_x_key", "k"}}},
		{"duplicate", "A = 1\na = 2\n", []iniPair{{"a", "1"}}},
	} {
		if got := parseINI(c.text); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
