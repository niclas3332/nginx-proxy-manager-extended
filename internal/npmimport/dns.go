package npmimport

import (
	"encoding/json"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs/dnscatalog"
)

// DNSMapping is the lego provider and environment values for the certbot credentials of one NPM certificate.
type DNSMapping struct {
	Provider string            // lego code
	Values   map[string]string // lego field → value; empty values dropped
	Dropped  []string          // INI keys that were not mapped (names only, as written in NPM, sorted)
}

// npmPlugins are the plugin ids of NPM's backend/certbot/dns-plugins.json (mapped + unmapped), sorted.
var npmPlugins = []string{
	"acmedns", "active24", "aliyun", "arvan", "azure", "baidu", "beget", "bunny", "cdmon", "cloudflare",
	"cloudns", "cloudxns", "constellix", "corenetworks", "cpanel", "ddnss", "desec", "digitalocean", "directadmin", "dnsimple",
	"dnsmadeeasy", "dnsmulti", "dnspod", "domainoffensive", "domeneshop", "duckdns", "dynu", "easydns", "edgedns", "edgeone",
	"eurodns", "firstdomains", "freedns", "gandi", "gcore", "glesys", "godaddy", "google", "googledomains", "he",
	"he-ddns", "hetzner", "hetzner-cloud", "hosterby", "hostinger", "hostingnl", "hover", "infomaniak", "inwx", "ionos",
	"ip-projects", "ispconfig", "isset", "joker", "kas", "leaseweb", "linode", "loopia", "luadns", "lws",
	"mchost24", "mijnhost", "namecheap", "namecom", "neostrada", "netcup", "nicru", "njalla", "nsone", "oci",
	"ovh", "plesk", "porkbun", "powerdns", "rcode0", "regru", "rfc2136", "rockenstein", "route53", "scaleway",
	"selectelv2", "simply", "spaceship", "strato", "tencentcloud", "timeweb", "transip", "vultr", "websupport", "wedos",
	"zoneedit",
}

// npmUnmapped are NPM plugins without a lego equivalent (or whose credential is only a file path).
var npmUnmapped = []string{
	"acmedns", "cdmon", "firstdomains", "freedns", "he", "he-ddns", "hover", "hosterby", "ip-projects", "isset",
	"lws", "mchost24", "neostrada", "oci", "rockenstein", "strato", "transip",
}

// pluginMap maps one NPM plugin to a lego provider.
type pluginMap struct {
	code   string            // lego code ("" for dnsmulti: taken from the credentials)
	fields map[string]string // INI key (lower-case) → lego field
	extra  []string          // lego fields set by the plugin's special transform
}

// jokerAPIMode is set by the joker transform; listed in the table so the drift test checks it.
const jokerAPIMode = "JOKER_API_MODE"

type iniFields = map[string]string

var dnsPlugins = map[string]pluginMap{
	"active24":        {"active24", iniFields{"dns_active24_api_key": "ACTIVE24_API_KEY", "dns_active24_secret": "ACTIVE24_SECRET"}, nil},
	"aliyun":          {"alidns", iniFields{"dns_aliyun_access_key": "ALICLOUD_ACCESS_KEY", "dns_aliyun_access_key_secret": "ALICLOUD_SECRET_KEY"}, nil},
	"arvan":           {"arvancloud", iniFields{"dns_arvan_key": "ARVANCLOUD_API_KEY"}, nil},
	"azure":           {"azuredns", iniFields{"dns_azure_sp_client_id": "AZURE_CLIENT_ID", "dns_azure_sp_client_secret": "AZURE_CLIENT_SECRET", "dns_azure_tenant_id": "AZURE_TENANT_ID"}, []string{"AZURE_SUBSCRIPTION_ID", "AZURE_RESOURCE_GROUP"}},
	"baidu":           {"baiducloud", iniFields{"dns_baidu_access_key": "BAIDUCLOUD_ACCESS_KEY_ID", "dns_baidu_secret_key": "BAIDUCLOUD_SECRET_ACCESS_KEY"}, nil},
	"beget":           {"beget", iniFields{"dns_beget_plugin_username": "BEGET_USERNAME", "dns_beget_plugin_password": "BEGET_PASSWORD"}, nil},
	"bunny":           {"bunny", iniFields{"dns_bunny_api_key": "BUNNY_API_KEY"}, nil},
	"cloudflare":      {"cloudflare", iniFields{"dns_cloudflare_api_token": "CF_DNS_API_TOKEN", "dns_cloudflare_email": "CF_API_EMAIL", "dns_cloudflare_api_key": "CF_API_KEY"}, nil},
	"cloudns":         {"cloudns", iniFields{"dns_cloudns_auth_id": "CLOUDNS_AUTH_ID", "dns_cloudns_sub_auth_id": "CLOUDNS_SUB_AUTH_ID", "dns_cloudns_auth_password": "CLOUDNS_AUTH_PASSWORD"}, nil},
	"cloudxns":        {"cloudxns", iniFields{"dns_cloudxns_api_key": "CLOUDXNS_API_KEY", "dns_cloudxns_secret_key": "CLOUDXNS_SECRET_KEY"}, nil},
	"constellix":      {"constellix", iniFields{"dns_constellix_apikey": "CONSTELLIX_API_KEY", "dns_constellix_secretkey": "CONSTELLIX_SECRET_KEY"}, nil},
	"corenetworks":    {"corenetworks", iniFields{"dns_corenetworks_username": "CORENETWORKS_LOGIN", "dns_corenetworks_password": "CORENETWORKS_PASSWORD"}, nil},
	"cpanel":          {"cpanel", iniFields{"cpanel_url": "CPANEL_BASE_URL", "cpanel_username": "CPANEL_USERNAME", "cpanel_token": "CPANEL_TOKEN"}, nil},
	"ddnss":           {"ddnss", iniFields{"dns_ddnss_token": "DDNSS_KEY"}, nil},
	"desec":           {"desec", iniFields{"dns_desec_token": "DESEC_TOKEN"}, nil},
	"digitalocean":    {"digitalocean", iniFields{"dns_digitalocean_token": "DO_AUTH_TOKEN"}, nil},
	"directadmin":     {"directadmin", iniFields{"directadmin_url": "DIRECTADMIN_API_URL", "directadmin_username": "DIRECTADMIN_USERNAME", "directadmin_password": "DIRECTADMIN_PASSWORD"}, nil},
	"dnsimple":        {"dnsimple", iniFields{"dns_dnsimple_token": "DNSIMPLE_OAUTH_TOKEN"}, nil},
	"dnsmadeeasy":     {"dnsmadeeasy", iniFields{"dns_dnsmadeeasy_api_key": "DNSMADEEASY_API_KEY", "dns_dnsmadeeasy_secret_key": "DNSMADEEASY_API_SECRET"}, nil},
	"dnsmulti":        {"", nil, nil},
	"dnspod":          {"dnspod", iniFields{"dns_dnspod_api_token": "DNSPOD_API_KEY"}, nil},
	"domainoffensive": {"dode", iniFields{"dns_domainoffensive_api_token": "DODE_TOKEN"}, nil},
	"domeneshop":      {"domeneshop", iniFields{"dns_domeneshop_client_token": "DOMENESHOP_API_TOKEN", "dns_domeneshop_client_secret": "DOMENESHOP_API_SECRET"}, nil},
	"duckdns":         {"duckdns", iniFields{"dns_duckdns_token": "DUCKDNS_TOKEN"}, nil},
	"dynu":            {"dynu", iniFields{"dns_dynu_auth_token": "DYNU_API_KEY"}, nil},
	"easydns":         {"easydns", iniFields{"dns_easydns_usertoken": "EASYDNS_TOKEN", "dns_easydns_userkey": "EASYDNS_KEY", "dns_easydns_endpoint": "EASYDNS_ENDPOINT"}, nil},
	"edgedns":         {"edgedns", iniFields{"client_token": "AKAMAI_CLIENT_TOKEN", "access_token": "AKAMAI_ACCESS_TOKEN", "client_secret": "AKAMAI_CLIENT_SECRET", "host": "AKAMAI_HOST"}, nil},
	"edgeone":         {"edgeone", iniFields{"dns_edgeone_secret_id": "EDGEONE_SECRET_ID", "dns_edgeone_secret_key": "EDGEONE_SECRET_KEY"}, nil},
	"eurodns":         {"eurodns", iniFields{"dns_eurodns_applicationid": "EURODNS_APP_ID", "dns_eurodns_apikey": "EURODNS_API_KEY"}, nil},
	"gandi":           {"gandiv5", iniFields{"dns_gandi_token": "GANDIV5_PERSONAL_ACCESS_TOKEN", "dns_gandi_api_key": "GANDIV5_API_KEY"}, nil},
	"gcore":           {"gcore", iniFields{"dns_gcore_apitoken": "GCORE_PERMANENT_API_TOKEN"}, nil},
	"glesys":          {"glesys", iniFields{"dns_glesys_user": "GLESYS_API_USER", "dns_glesys_password": "GLESYS_API_KEY"}, nil},
	"godaddy":         {"godaddy", iniFields{"dns_godaddy_key": "GODADDY_API_KEY", "dns_godaddy_secret": "GODADDY_API_SECRET"}, nil},
	"google":          {"gcloud", nil, []string{"GCE_SERVICE_ACCOUNT", "GCE_PROJECT"}},
	"googledomains":   {"googledomains", iniFields{"dns_google_domains_access_token": "GOOGLE_DOMAINS_ACCESS_TOKEN"}, nil},
	"hetzner":         {"hetzner", iniFields{"dns_hetzner_api_token": "HETZNER_API_TOKEN"}, nil},
	"hetzner-cloud":   {"hetzner", iniFields{"dns_hetzner_cloud_api_token": "HETZNER_API_TOKEN"}, nil},
	"hostinger":       {"hostinger", iniFields{"dns_hostinger_api_token": "HOSTINGER_API_TOKEN"}, nil},
	"hostingnl":       {"hostingnl", iniFields{"dns_hostingnl_api_key": "HOSTINGNL_API_KEY"}, nil},
	"infomaniak":      {"infomaniak", iniFields{"dns_infomaniak_token": "INFOMANIAK_ACCESS_TOKEN"}, nil},
	"inwx":            {"inwx", iniFields{"dns_inwx_username": "INWX_USERNAME", "dns_inwx_password": "INWX_PASSWORD", "dns_inwx_shared_secret": "INWX_SHARED_SECRET"}, nil},
	"ionos":           {"ionos", nil, []string{"IONOS_API_KEY"}},
	"ispconfig":       {"ispconfig", iniFields{"dns_ispconfig_username": "ISPCONFIG_USERNAME", "dns_ispconfig_password": "ISPCONFIG_PASSWORD", "dns_ispconfig_endpoint": "ISPCONFIG_SERVER_URL"}, nil},
	"joker":           {"joker", iniFields{"dns_joker_username": "JOKER_USERNAME", "dns_joker_password": "JOKER_PASSWORD"}, []string{jokerAPIMode}},
	"kas":             {"allinkl", iniFields{"dns_kas_user": "ALL_INKL_LOGIN", "dns_kas_password": "ALL_INKL_PASSWORD"}, nil},
	"leaseweb":        {"leaseweb", iniFields{"dns_leaseweb_api_token": "LEASEWEB_API_KEY"}, nil},
	"linode":          {"linode", iniFields{"dns_linode_key": "LINODE_TOKEN"}, nil},
	"loopia":          {"loopia", iniFields{"dns_loopia_user": "LOOPIA_API_USER", "dns_loopia_password": "LOOPIA_API_PASSWORD"}, nil},
	"luadns":          {"luadns", iniFields{"dns_luadns_email": "LUADNS_API_USERNAME", "dns_luadns_token": "LUADNS_API_TOKEN"}, nil},
	"mijnhost":        {"mijnhost", iniFields{"dns_mijn_host_api_key": "MIJNHOST_API_KEY"}, nil},
	"namecheap":       {"namecheap", iniFields{"dns_namecheap_username": "NAMECHEAP_API_USER", "dns_namecheap_api_key": "NAMECHEAP_API_KEY"}, nil},
	"namecom":         {"namedotcom", iniFields{"dns_namecom_username": "NAMECOM_USERNAME", "dns_namecom_token": "NAMECOM_API_TOKEN"}, nil},
	"netcup":          {"netcup", iniFields{"dns_netcup_customer_id": "NETCUP_CUSTOMER_NUMBER", "dns_netcup_api_key": "NETCUP_API_KEY", "dns_netcup_api_password": "NETCUP_API_PASSWORD"}, nil},
	"nicru":           {"nicru", iniFields{"dns_nicru_client_id": "NICRU_SERVICE_ID", "dns_nicru_client_secret": "NICRU_SECRET", "dns_nicru_username": "NICRU_USER", "dns_nicru_password": "NICRU_PASSWORD", "dns_nicru_service": "NICRU_SERVICE_NAME"}, nil},
	"njalla":          {"njalla", iniFields{"dns_njalla_token": "NJALLA_TOKEN"}, nil},
	"nsone":           {"ns1", iniFields{"dns_nsone_api_key": "NS1_API_KEY"}, nil},
	"ovh":             {"ovh", iniFields{"dns_ovh_endpoint": "OVH_ENDPOINT", "dns_ovh_application_key": "OVH_APPLICATION_KEY", "dns_ovh_application_secret": "OVH_APPLICATION_SECRET", "dns_ovh_consumer_key": "OVH_CONSUMER_KEY"}, nil},
	"plesk":           {"plesk", iniFields{"dns_plesk_username": "PLESK_USERNAME", "dns_plesk_password": "PLESK_PASSWORD", "dns_plesk_api_url": "PLESK_SERVER_BASE_URL"}, nil},
	"porkbun":         {"porkbun", iniFields{"dns_porkbun_key": "PORKBUN_API_KEY", "dns_porkbun_secret": "PORKBUN_SECRET_API_KEY"}, nil},
	"powerdns":        {"pdns", iniFields{"dns_powerdns_api_url": "PDNS_API_URL", "dns_powerdns_api_key": "PDNS_API_KEY"}, nil},
	"regru":           {"regru", iniFields{"dns_username": "REGRU_USERNAME", "dns_password": "REGRU_PASSWORD"}, nil},
	"rfc2136":         {"rfc2136", iniFields{"dns_rfc2136_name": "DNSUPDATE_TSIG_KEY", "dns_rfc2136_secret": "DNSUPDATE_TSIG_SECRET"}, []string{"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_ALGORITHM"}},
	"route53":         {"route53", iniFields{"aws_access_key_id": "AWS_ACCESS_KEY_ID", "aws_secret_access_key": "AWS_SECRET_ACCESS_KEY", "region": "AWS_REGION"}, []string{"AWS_REGION"}},
	"scaleway":        {"scaleway", iniFields{"dns_scaleway_application_token": "SCW_SECRET_KEY"}, nil},
	"selectelv2":      {"selectelv2", iniFields{"dns_selectel_api_v2_account_id": "SELECTELV2_ACCOUNT_ID", "dns_selectel_api_v2_username": "SELECTELV2_USERNAME", "dns_selectel_api_v2_password": "SELECTELV2_PASSWORD"}, nil},
	"simply":          {"simply", iniFields{"dns_simply_account_name": "SIMPLY_ACCOUNT_NAME", "dns_simply_api_key": "SIMPLY_API_KEY"}, nil},
	"spaceship":       {"spaceship", iniFields{"api_key": "SPACESHIP_API_KEY", "api_secret": "SPACESHIP_API_SECRET"}, nil},
	"tencentcloud":    {"tencentcloud", iniFields{"dns_tencentcloud_secret_id": "TENCENTCLOUD_SECRET_ID", "dns_tencentcloud_secret_key": "TENCENTCLOUD_SECRET_KEY"}, nil},
	"timeweb":         {"timewebcloud", iniFields{"dns_timeweb_api_key": "TIMEWEBCLOUD_AUTH_TOKEN"}, nil},
	"vultr":           {"vultr", iniFields{"dns_vultr_key": "VULTR_API_KEY"}, nil},
	"websupport":      {"websupport", iniFields{"dns_websupport_identifier": "WEBSUPPORT_API_KEY", "dns_websupport_secret_key": "WEBSUPPORT_SECRET"}, nil},
	"wedos":           {"wedos", iniFields{"dns_wedos_user": "WEDOS_USERNAME", "dns_wedos_auth": "WEDOS_WAPI_PASSWORD"}, nil},
	"zoneedit":        {"zoneedit", iniFields{"dns_zoneedit_user": "ZONEEDIT_USER", "dns_zoneedit_token": "ZONEEDIT_AUTH_TOKEN"}, nil},
	"rcode0":          {"rcodezero", iniFields{"dns_rcode0_api_key": "RCODEZERO_API_TOKEN"}, nil},
}

// iniPair is one `key = value` line of a certbot credentials file.
type iniPair struct{ key, value string }

// dnsNotes are plain-language notes for NPM plugins whose credentials need user action in npme.
var dnsNotes = map[string]string{
	"hetzner":    "Hetzner: an old DNS Console token does not work any more. Create an API token in the Hetzner Console (Security → API tokens) and update this DNS credential.",
	"selectelv2": "Selectel: npme needs the project ID, but NPM stores only the project name. Add SELECTELV2_PROJECT_ID to this DNS credential.",
	"cpanel":     "cPanel: npme needs an API token; a password alone does not work. Create an API token in cPanel and add it to this DNS credential.",
}

// DNSNote returns the note for an NPM plugin that needs user action, or "".
func DNSNote(plugin string) string { return dnsNotes[plugin] }

// parseINI reads certbot credentials: `key = value` lines; a leading UTF-8 BOM, comments (#, ;), [section]
// headers and lines without `=` are ignored. Keys are lower-case without a `certbot_dns_<x>:` prefix; values
// are trimmed, lose one pair of surrounding quotes and, like configobj, an inline comment (` #` or ` ;`).
// The first occurrence of a key wins.
func parseINI(text string) []iniPair {
	pairs, _ := parseINIKeys(text)
	return pairs
}

// parseINIKeys is parseINI that also returns the key of every pair as written (case kept, prefix removed).
func parseINIKeys(text string) (out []iniPair, written map[string]string) {
	written = map[string]string{}
	seen := map[string]bool{}
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' || line[0] == '[' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		raw := strings.TrimSpace(k)
		k = strings.ToLower(raw)
		if strings.HasPrefix(k, "certbot_dns_") {
			if _, rest, ok := strings.Cut(k, ":"); ok {
				k = strings.TrimSpace(rest)
				_, raw, _ = strings.Cut(raw, ":")
				raw = strings.TrimSpace(raw)
			}
		}
		v = iniValue(strings.TrimSpace(v))
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		written[k] = raw
		out = append(out, iniPair{k, v})
	}
	return out, written
}

// iniValue removes one pair of surrounding quotes or, for an unquoted value, an inline comment that starts
// with whitespace followed by # or ;.
func iniValue(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		if end := strings.IndexByte(v[1:], v[0]) + 1; end > 0 {
			rest := strings.TrimSpace(v[end+1:])
			if rest == "" || rest[0] == '#' || rest[0] == ';' {
				return v[1:end]
			}
		}
	}
	for i := 1; i < len(v); i++ {
		if (v[i] == '#' || v[i] == ';') && (v[i-1] == ' ' || v[i-1] == '\t') {
			return strings.TrimSpace(v[:i])
		}
	}
	return v
}

// MapDNS maps an NPM plugin id and its credentials text. ok is false for an unmapped or unknown plugin,
// or when no credential value is left.
func MapDNS(plugin, credentials string) (m DNSMapping, ok bool) {
	pm, known := dnsPlugins[plugin]
	if !known {
		return DNSMapping{}, false
	}
	m = DNSMapping{Provider: pm.code, Values: map[string]string{}}
	set := func(field, value string) {
		if value != "" {
			m.Values[field] = value
		}
	}

	if plugin == "google" {
		// certbot-dns-google: the credentials are the service account JSON; lego's GCE_SERVICE_ACCOUNT takes its content.
		text := strings.TrimSpace(credentials)
		var sa struct {
			ProjectID string `json:"project_id"`
		}
		if !strings.HasPrefix(text, "{") || json.Unmarshal([]byte(text), &sa) != nil {
			return DNSMapping{}, false
		}
		set("GCE_SERVICE_ACCOUNT", text)
		set("GCE_PROJECT", sa.ProjectID)
		return m, true
	}

	pairs, written := parseINIKeys(credentials)
	kv := make(map[string]string, len(pairs))
	for _, p := range pairs {
		kv[p.key] = p.value
	}
	used := map[string]bool{}
	// drop records the key as written in NPM: only a key that is lower-case as written is shown by name.
	drop := func(key string) { m.Dropped = append(m.Dropped, written[key]) }

	switch plugin {
	case "dnsmulti":
		// certbot-dns-multi runs lego itself: dns_multi_provider is the lego code, other keys are lego fields.
		p, found := dnscatalog.Get(strings.ToLower(kv["dns_multi_provider"]))
		if !found {
			return DNSMapping{}, false
		}
		m.Provider = p.Code
		for _, pr := range pairs {
			if pr.key == "dns_multi_provider" {
				continue
			}
			if f := strings.ToUpper(pr.key); p.HasField(f) {
				set(f, pr.value)
			} else {
				drop(pr.key)
			}
		}
		return finish(m)
	case "cloudflare":
		// certbot rejects an API token together with the global key; the token is the recommended one.
		if kv["dns_cloudflare_api_token"] != "" {
			for _, k := range []string{"dns_cloudflare_email", "dns_cloudflare_api_key"} {
				if _, has := kv[k]; has {
					drop(k)
					used[k] = true
				}
			}
		}
	case "gandi":
		// lego deprecates the API key; a personal access token wins.
		if _, has := kv["dns_gandi_api_key"]; has && kv["dns_gandi_token"] != "" {
			drop("dns_gandi_api_key")
			used["dns_gandi_api_key"] = true
		}
	case "ionos":
		// lego's IONOS_API_KEY is "<prefix>.<secret>".
		used["dns_ionos_prefix"], used["dns_ionos_secret"] = true, true
		if kv["dns_ionos_prefix"] != "" && kv["dns_ionos_secret"] != "" {
			set("IONOS_API_KEY", kv["dns_ionos_prefix"]+"."+kv["dns_ionos_secret"])
		}
	case "rfc2136":
		used["dns_rfc2136_server"], used["dns_rfc2136_port"], used["dns_rfc2136_algorithm"] = true, true, true
		if srv := kv["dns_rfc2136_server"]; srv != "" {
			port := kv["dns_rfc2136_port"]
			if port == "" {
				port = "53"
			}
			set("DNSUPDATE_NAMESERVER", net.JoinHostPort(srv, port))
		}
		if kv["dns_rfc2136_name"] != "" {
			set("DNSUPDATE_TSIG_ALGORITHM", tsigAlgorithm(kv["dns_rfc2136_algorithm"]))
		}
	case "azure":
		mapAzureZones(pairs, set, used, drop)
	}

	for _, p := range pairs {
		if used[p.key] {
			continue
		}
		if f, mapped := pm.fields[p.key]; mapped {
			set(f, p.value)
		} else {
			drop(p.key)
		}
	}
	return finish(m, mapConstants(plugin, m)...)
}

// mapConstants are fixed values a plugin implies; they are added only when credential values exist.
func mapConstants(plugin string, m DNSMapping) []iniPair {
	switch plugin {
	case "joker":
		// certbot-dns-joker uses Joker's DynDNS (SVC) API with username and password.
		return []iniPair{{jokerAPIMode, "SVC"}}
	case "route53":
		if m.Values["AWS_REGION"] == "" {
			// Route 53 is global; the AWS SDK only needs some region.
			return []iniPair{{"AWS_REGION", "us-east-1"}}
		}
	}
	return nil
}

// finish sorts Dropped and reports ok when a credential value exists; constants are added after that check.
func finish(m DNSMapping, constants ...iniPair) (DNSMapping, bool) {
	if len(m.Values) == 0 {
		return DNSMapping{}, false
	}
	for _, c := range constants {
		m.Values[c.key] = c.value
	}
	slices.Sort(m.Dropped)
	return m, true
}

// tsigAlgorithm converts a certbot algorithm name (HMAC-SHA512) to the miekg/dns form lego expects
// (hmac-sha512.). certbot uses HMAC-MD5 when none is set; lego rejects MD5, so its construct check fails.
func tsigAlgorithm(certbot string) string {
	a := strings.ToLower(strings.TrimSpace(certbot))
	if a == "" || a == "hmac-md5" {
		return "hmac-md5.sig-alg.reg.int."
	}
	if !strings.HasSuffix(a, ".") {
		a += "."
	}
	return a
}

// mapAzureZones reads the first dns_azure_zone<N> line ("<zone>:/subscriptions/<sub>/resourceGroups/<rg>")
// into AZURE_SUBSCRIPTION_ID and AZURE_RESOURCE_GROUP. Later zone lines with the same subscription and
// resource group are covered; others (and unreadable lines) are dropped.
func mapAzureZones(pairs []iniPair, set func(string, string), used map[string]bool, drop func(string)) {
	var sub, rg string
	for _, p := range pairs {
		n, isZone := strings.CutPrefix(p.key, "dns_azure_zone")
		if !isZone {
			continue
		}
		if _, err := strconv.Atoi(n); err != nil {
			continue
		}
		used[p.key] = true
		s, r := azureZone(p.value)
		switch {
		case s == "" || r == "":
			drop(p.key)
		case sub == "":
			sub, rg = s, r
			set("AZURE_SUBSCRIPTION_ID", s)
			set("AZURE_RESOURCE_GROUP", r)
		case s != sub || r != rg:
			drop(p.key)
		}
	}
}

func azureZone(v string) (sub, rg string) {
	_, id, ok := strings.Cut(v, ":")
	if !ok {
		return "", ""
	}
	seg := strings.Split(strings.Trim(strings.TrimSpace(id), "/"), "/")
	for i := 0; i+1 < len(seg); i++ {
		switch strings.ToLower(seg[i]) {
		case "subscriptions":
			sub = seg[i+1]
		case "resourcegroups":
			rg = seg[i+1]
		}
	}
	return sub, rg
}
