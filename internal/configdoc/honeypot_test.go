package configdoc

import (
	"reflect"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// A honeypot host travels in YAML v2 with honeypot{response, ban} and its certificate: the export parses back to the
// same document, the import into the same npme is unchanged and into an empty one creates the host (matched by kind
// and domains).
func TestHoneypotRoundTrip(t *testing.T) {
	const idTrap = "0193a000-0000-7000-8000-000000000071"
	src := fixture(t)
	src.hs = []hosts.Host{{ID: idTrap, Name: "trap", Kind: hosts.KindHoneypot, Enabled: true, Domains: []string{"trap.example.com"},
		CertificateID: idCertWild, TLS: hosts.TLSOptions{HTTP2: true}, Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"},
		Privacy: "full", Honeypot: &hosts.HoneypotConfig{Response: hosts.HoneypotItWorks, Ban: hosts.HoneypotBanEver}}}
	d := export(t, src, ExportOptions{Secrets: true, Names: NewNames()})
	b, err := Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "kind: honeypot") || !strings.Contains(string(b), "response: it_works") || !strings.Contains(string(b), "ban: forever") {
		t.Fatalf("export:\n%s", b)
	}
	got, err := Parse(b)
	if err != nil || !reflect.DeepEqual(got, d) {
		t.Fatalf("round trip: %v\n%s", err, b)
	}
	// v1 export (no names) skips it
	if v1 := export(t, src, ExportOptions{}); len(v1.Hosts) != 0 || len(v1.Skipped) != 1 {
		t.Fatalf("v1 export %+v", v1)
	}

	cur := src.current()
	cur.Names = NewNames()
	plan, _, err := BuildPlan(got, cur)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range plan.Items {
		if it.Kind == KindHost && (it.Status != StatusUnchanged || it.ExistingID != idTrap) {
			t.Fatalf("import into the same npme: %+v", it)
		}
	}

	empty := Current{Names: NewNames(), Certificates: []certs.Certificate{src.certList[0]}, DNSCredentials: src.creds}
	plan, ch, err := BuildPlan(got, empty)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Blocked || len(ch.Batch.Hosts) != 1 {
		t.Fatalf("import into an empty npme: %+v", plan.Items)
	}
	h := ch.Batch.Hosts[0]
	if h.Kind != hosts.KindHoneypot || h.Honeypot == nil || *h.Honeypot != (hosts.HoneypotConfig{Response: "it_works", Ban: "forever"}) ||
		h.CertificateID != idCertWild || h.Privacy != "full" {
		t.Fatalf("imported host %+v", h)
	}
}
