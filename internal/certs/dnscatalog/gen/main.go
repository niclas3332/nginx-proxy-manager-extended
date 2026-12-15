// Command gen writes ../providers.json from the provider descriptors
// (providers/dns/*/*.toml) of the lego version in go.mod.
//
// Excluded fields: env names ending in _FILE, _PATH or _FILENAME (case-insensitive),
// plus fields whose description says they take a file path. Fields that take
// file content (for example GCE_SERVICE_ACCOUNT, a JSON key as text) stay.
// Excluded in lego v4.35.2:
//
//	ACME_DNS_STORAGE_PATH            (suffix)
//	AWS_SHARED_CREDENTIALS_FILE      (suffix)
//	AZURE_CLIENT_CERTIFICATE_PATH    (suffix)
//	DNSUPDATE_TSIG_FILE              (suffix)
//	DNSUPDATE_TSIG_GSS_KEYTAB_FILE   (suffix)
//	GCE_SERVICE_ACCOUNT_FILE         (suffix)
//	OCI_CONFIG_FILE                  (suffix)
//	OCI_PRIVATE_KEY_PATH             (suffix)
//	TF_VAR_private_key_path          (suffix, alias of OCI_PRIVATE_KEY_PATH)
//	TRANSIP_PRIVATE_KEY_PATH         (suffix)
//	AKAMAI_EDGERC                    (description: path to the .edgerc file)
//	HYPERONE_PASSPORT_LOCATION       (description: passport file location)
//	INFOBLOX_CA_CERTIFICATE          (description: path to the CA certificate)
//
// Providers without any credential field left after exclusion are dropped, as they
// cannot be configured (exec would run a command from the process env, manual asks
// on stdin). Dropped in lego v4.35.2: exec, hyperone, manual.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

type field struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type provider struct {
	Code        string  `json:"code"`
	Name        string  `json:"name"`
	URL         string  `json:"url"`
	Credentials []field `json:"credentials"`
	Additional  []field `json:"additional"`
}

type descriptor struct {
	Name          string
	URL           string
	Code          string
	Configuration struct {
		Credentials map[string]string
		Additional  map[string]string
	}
}

// pathFields take a file path although their name has no file suffix.
var pathFields = map[string]bool{
	"AKAMAI_EDGERC":              true,
	"HYPERONE_PASSPORT_LOCATION": true,
	"INFOBLOX_CA_CERTIFICATE":    true,
}

func excluded(name string) bool {
	u := strings.ToUpper(name)
	return strings.HasSuffix(u, "_FILE") || strings.HasSuffix(u, "_PATH") ||
		strings.HasSuffix(u, "_FILENAME") || pathFields[name]
}

func fields(m map[string]string) []field {
	out := []field{}
	for n, d := range m {
		if !excluded(n) {
			out = append(out, field{Name: n, Description: strings.TrimSpace(d)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func run() error {
	dir, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/go-acme/lego/v4").Output()
	if err != nil {
		return fmt.Errorf("find lego: %w", err)
	}
	files, err := filepath.Glob(filepath.Join(strings.TrimSpace(string(dir)), "providers", "dns", "*", "*.toml"))
	if err != nil {
		return err
	}
	var all []provider
	for _, f := range files {
		var d descriptor
		if _, err := toml.DecodeFile(f, &d); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if d.Code == "" {
			return fmt.Errorf("%s: no Code", f)
		}
		creds := fields(d.Configuration.Credentials)
		if len(creds) == 0 {
			continue
		}
		all = append(all, provider{
			Code: d.Code, Name: d.Name, URL: d.URL,
			Credentials: creds,
			Additional:  fields(d.Configuration.Additional),
		})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Code < all[j].Code })
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(all); err != nil {
		return err
	}
	return os.WriteFile("providers.json", buf.Bytes(), 0o644)
}
