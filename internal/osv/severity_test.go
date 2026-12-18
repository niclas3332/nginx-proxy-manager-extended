package osv

import (
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
)

func TestSeverity(t *testing.T) {
	for vec, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H": 7.2,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
	} {
		if got, err := CVSS3BaseScore(vec); err != nil || got != want {
			t.Errorf("%s = %v, %v; want %v", vec, got, err, want)
		}
	}
	if _, err := CVSS3BaseScore("CVSS:3.1/AV:N"); err == nil {
		t.Error("incomplete vector accepted")
	}
	v98 := SeverityScore{"CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
	v72 := SeverityScore{"CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}
	cases := []struct {
		name  string
		v     Vuln
		label string
		score float64
		mal   bool
	}{
		{"malicious", Vuln{ID: "MAL-2023-100"}, "critical", 0, true},
		{"database severity wins", Vuln{ID: "GHSA-x", DatabaseSeverity: "MODERATE", Severity: []SeverityScore{v98}}, "medium", 9.8, false},
		{"vector only", Vuln{ID: "GHSA-y", Severity: []SeverityScore{v72}}, "high", 7.2, false},
		{"v4 only", Vuln{ID: "GHSA-z", Severity: []SeverityScore{{"CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}}}, "critical", 9.3, false},
	}
	for _, c := range cases {
		l, s, m := Label(c.v)
		if l != c.label || s != c.score || m != c.mal {
			t.Errorf("%s: %s %v %v", c.name, l, s, m)
		}
	}
}

func TestFixedVersion(t *testing.T) {
	mk := func(eco, name string, rs ...Range) Vuln {
		var a Affected
		a.Package.Ecosystem, a.Package.Name, a.Ranges = eco, name, rs
		return Vuln{Affected: []Affected{a}}
	}
	cmp := lockfile.CompareVersions
	lodash := mk("npm", "lodash", Range{"SEMVER", []Event{{Introduced: "0"}, {Fixed: "4.17.21"}}})
	if got := FixedVersion(lodash, "npm", "lodash", []string{"4.17.15"}, cmp); got != "4.17.21" {
		t.Errorf("lodash = %q", got)
	}
	sym := mk("Packagist", "symfony/http-kernel",
		Range{"ECOSYSTEM", []Event{{Introduced: "4.3.0"}, {Fixed: "4.4.13"}}},
		Range{"ECOSYSTEM", []Event{{Introduced: "5.0.0"}, {Fixed: "5.1.5"}}})
	if got := FixedVersion(sym, "Packagist", "symfony/http-kernel", []string{"v5.0.2"}, cmp); got != "5.1.5" {
		t.Errorf("symfony = %q", got)
	}
	if got := FixedVersion(sym, "Packagist", "symfony/http-kernel", []string{"4.4.0", "5.0.2"}, cmp); got != "5.1.5" {
		t.Errorf("highest installed = %q", got)
	}
	last := mk("npm", "p", Range{"SEMVER", []Event{{Introduced: "0"}, {LastAffected: "2.0.0"}}})
	if got := FixedVersion(last, "npm", "p", []string{"1.0.0"}, cmp); got != "" {
		t.Errorf("last_affected = %q", got)
	}
	if got := FixedVersion(lodash, "npm", "other", []string{"4.17.15"}, cmp); got != "" {
		t.Errorf("other package = %q", got)
	}
}
