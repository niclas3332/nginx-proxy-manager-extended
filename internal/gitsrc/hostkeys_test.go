package gitsrc

import (
	"errors"
	"testing"
)

// TestPinnedHosts: the embedded known_hosts parses into the 4 pinned hosts, and their keys hold for port 22 only:
// a key presented by github.com on another port, also with a trusted line of port 22, is unknown (not a mismatch).
func TestPinnedHosts(t *testing.T) {
	if len(pinned) != 4 {
		t.Fatalf("pinned hosts: %d, want 4", len(pinned))
	}
	k, err := GenerateKey("test")
	if err != nil {
		t.Fatal(err)
	}
	key, err := parseKeyLine(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	var seen string
	_ = HostKeyCallback("github.com", 22, "", &seen)("", nil, key) // the known_hosts line of port 22
	for _, trusted := range []string{"", seen} {
		var he *HostKeyError
		err := HostKeyCallback("github.com", 2222, trusted, nil)("", nil, key)
		if !errors.As(err, &he) || he.Status != HostKeyUnknown {
			t.Errorf("[github.com]:2222 with trusted %q: %v, want host_key_unknown", trusted, err)
		}
	}
}
