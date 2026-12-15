package dnscatalog

import (
	"strings"
	"testing"

	"github.com/go-acme/lego/v4/providers/dns"
)

func TestCatalogMatchesLego(t *testing.T) {
	all := All()
	if len(all) < 190 {
		t.Fatalf("catalog has %d providers, want >= 190", len(all))
	}
	for _, p := range all {
		_, err := dns.NewDNSChallengeProviderByName(p.Code)
		if err != nil && strings.Contains(err.Error(), "unrecognized DNS provider") {
			t.Errorf("%s: lego does not know this provider", p.Code)
		}
		for _, f := range append(append([]Field{}, p.Credentials...), p.Additional...) {
			for _, s := range []string{"_FILE", "_PATH", "_FILENAME"} {
				if strings.HasSuffix(strings.ToUpper(f.Name), s) {
					t.Errorf("%s: field %s must be excluded", p.Code, f.Name)
				}
			}
		}
	}
	cf, ok := Get("cloudflare")
	if !ok || !cf.HasField("CF_DNS_API_TOKEN") {
		t.Fatal("cloudflare must have credential CF_DNS_API_TOKEN")
	}
	found := false
	for _, f := range cf.Credentials {
		found = found || f.Name == "CF_DNS_API_TOKEN"
	}
	if !found {
		t.Error("CF_DNS_API_TOKEN must be a credential")
	}
}
