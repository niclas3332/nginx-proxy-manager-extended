package analytics

import "testing"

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
