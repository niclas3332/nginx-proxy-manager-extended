package analytics

import (
	"strings"
	"testing"
)

func TestParseUpstreamTime(t *testing.T) {
	for in, want := range map[string]int64{
		"":                     -1,
		"-":                    -1,
		"0.5":                  500,
		"0.001, 0.002":         2,
		"1 : 2":                2000,
		"0.001, 0.002 : 0.003": 3,
		"0.004, -":             -1,
		"-0.5":                 0,
		"99999999":             3_600_000,
	} {
		got, err := parseUpstreamTime(in)
		if err != nil || got != want {
			t.Errorf("parseUpstreamTime(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := parseUpstreamTime("abc"); err == nil {
		t.Error("parseUpstreamTime(abc) accepted")
	}
}

func TestParseBlockFields(t *testing.T) {
	withBlk := strings.Replace(testJSON, `"trusted_proxy":"0"}`, `"trusted_proxy":"0","blk":"ua","uab":"l9scan"}`, 1)
	l, err := ParseDatagram([]byte("<190>Dec 16 12:00:00 npme: " + withBlk))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Normalize(l, &Snapshot{})
	if err != nil || r.Blocked != "ua" || r.UAHit != "l9scan" {
		t.Fatalf("blk/uab: %q %q %v", r.Blocked, r.UAHit, err)
	}
	l, err = ParseDatagram([]byte("<190>Dec 16 12:00:00 npme: " + testJSON))
	if err != nil {
		t.Fatal(err)
	}
	if r, err = Normalize(l, &Snapshot{}); err != nil || r.Blocked != "" || r.UAHit != "" {
		t.Fatalf("without blk/uab: %q %q %v", r.Blocked, r.UAHit, err)
	}
}
