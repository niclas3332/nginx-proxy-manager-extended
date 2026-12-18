package osv

import "testing"

func TestCVSS4Score(t *testing.T) {
	const p = "CVSS:4.0/"
	// Expected values come from the FIRST reference calculator (see cvss4_table.go). The brief expected 5.1 for the
	// UI:P vector; the reference calculator gives 5.3.
	cases := []struct {
		vector string
		want   float64
	}{
		{p + "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3},
		{p + "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10},
		{p + "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0},
		{p + "AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5},
		{p + "AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.3},
		{p + "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 8.7},
		{p + "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P", 8.9},
		{p + "AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L/E:U", 0.1},
		{p + "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/MSI:S/CR:L", 10},
		{p + "AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:H/SI:L/SA:N/MAV:L/MVI:N", 2},
	}
	for _, c := range cases {
		got, err := CVSS4Score(c.vector)
		if err != nil || got != c.want {
			t.Errorf("%s = %v, %v; want %v", c.vector, got, err, c.want)
		}
	}
	bad := []string{
		p + "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",           // missing SA
		p + "AV:N/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // duplicate AV
		"CVSS:3.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // wrong prefix
		p + "AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",      // unknown value
		p + "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/ZZ:N", // unknown metric
	}
	for _, v := range bad {
		if _, err := CVSS4Score(v); err == nil {
			t.Errorf("%s: want error", v)
		}
	}
}

func TestLabelCVSS4Only(t *testing.T) {
	v := Vuln{ID: "GHSA-xxxx-xxxx-xxxx", Severity: []SeverityScore{{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"}}}
	label, score, mal := Label(v)
	if label != "high" || score != 8.7 || mal {
		t.Fatalf("got %s %v %v", label, score, mal)
	}
}
