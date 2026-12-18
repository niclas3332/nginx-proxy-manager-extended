package main

import "testing"

func TestParseOwnerIDs(t *testing.T) {
	for _, tc := range []struct {
		puid, pgid string
		uid, gid   int
		set, err   bool
	}{
		{"", "", 0, 0, false, false},
		{"99", "100", 99, 100, true, false},
		{" 1000 ", "1000", 1000, 1000, true, false},
		{"99", "", 0, 0, false, true},
		{"", "100", 0, 0, false, true},
		{"0", "100", 0, 0, false, true},
		{"99", "0", 0, 0, false, true},
		{"-1", "100", 0, 0, false, true},
		{"abc", "100", 0, 0, false, true},
		{"199000", "100", 0, 0, false, true}, // the nginx user
		{"200001", "100", 0, 0, false, true}, // an app uid
		{"99", "219999", 0, 0, false, true},
		{"220000", "198999", 220000, 198999, true, false},
	} {
		env := map[string]string{"NPME_PUID": tc.puid, "NPME_PGID": tc.pgid}
		uid, gid, set, err := parseOwnerIDs(func(k string) string { return env[k] })
		if (err != nil) != tc.err || uid != tc.uid || gid != tc.gid || set != tc.set {
			t.Errorf("%q/%q: got %d %d %v %v", tc.puid, tc.pgid, uid, gid, set, err)
		}
	}
}
