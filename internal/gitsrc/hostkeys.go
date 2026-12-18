package gitsrc

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// HostKeyStatus describes how a host key is known.
type HostKeyStatus string

const (
	HostKeyPinned   HostKeyStatus = "pinned"   // host is in the embedded known_hosts and the key matches
	HostKeyTrusted  HostKeyStatus = "trusted"  // key matches the line the admin trusted for the source
	HostKeyUnknown  HostKeyStatus = "unknown"  // no trusted line yet: the admin must confirm the fingerprint
	HostKeyMismatch HostKeyStatus = "mismatch" // key differs from the pinned or trusted key
)

// HostKeyError is returned by the callback of HostKeyCallback when a key is unknown or does not match.
// Line is the known_hosts form of the presented key ("[host]:port" for port ≠ 22).
type HostKeyError struct {
	Host        string
	Port        int
	Status      HostKeyStatus
	Fingerprint string
	Line        string
}

func (e *HostKeyError) Error() string {
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	if e.Status == HostKeyUnknown {
		return fmt.Sprintf("SSH host key of %s is not trusted yet (%s)", addr, e.Fingerprint)
	}
	return fmt.Sprintf("SSH host key of %s does not match the expected key (presented %s)", addr, e.Fingerprint)
}

//go:embed known_hosts
var knownHostsFile []byte

// pinned maps a host name to its published keys (Ruling 4).
var pinned = parsePinned(knownHostsFile)

func parsePinned(data []byte) map[string][]ssh.PublicKey {
	m := map[string][]ssh.PublicKey{}
	for len(data) > 0 {
		_, hs, key, _, rest, err := ssh.ParseKnownHosts(data)
		if errors.Is(err, io.EOF) {
			break // after the last line
		}
		if err != nil {
			panic("gitsrc: the embedded known_hosts does not parse: " + err.Error()) // embedded: a build error, never user input
		}
		for _, h := range hs {
			m[h] = append(m[h], key)
		}
		data = rest
	}
	return m
}

// Pinned reports whether host has embedded keys; on port 22 any other key for it is always a mismatch.
func Pinned(host string) bool {
	_, ok := pinned[strings.ToLower(host)]
	return ok
}

func sameKey(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }

// HostKeyCallback checks pinned keys first (Ruling 4; they hold for port 22 only), then the trusted known_hosts line
// of the source. A trusted line for another host or port is unknown, not a mismatch. seen (may be nil) receives the
// presented key line, for trust-git-host-key. port 0 means 22.
func HostKeyCallback(host string, port int, trusted string, seen *string) ssh.HostKeyCallback {
	host = strings.ToLower(host)
	if port == 0 {
		port = 22
	}
	addr := knownhosts.Normalize(net.JoinHostPort(host, strconv.Itoa(port)))
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		line := knownhosts.Line([]string{addr}, key)
		if seen != nil {
			*seen = line
		}
		fail := func(st HostKeyStatus) error {
			return &HostKeyError{Host: host, Port: port, Status: st, Fingerprint: ssh.FingerprintSHA256(key), Line: line}
		}
		if keys, ok := pinned[host]; ok && port == 22 {
			if slices.ContainsFunc(keys, func(k ssh.PublicKey) bool { return sameKey(k, key) }) {
				return nil
			}
			return fail(HostKeyMismatch)
		}
		if strings.TrimSpace(trusted) == "" {
			return fail(HostKeyUnknown)
		}
		_, hs, tk, _, _, err := ssh.ParseKnownHosts([]byte(trusted))
		if err == nil && !slices.Contains(hs, addr) {
			return fail(HostKeyUnknown) // trusted for another host or port
		}
		if err != nil || !sameKey(tk, key) {
			return fail(HostKeyMismatch)
		}
		return nil
	}
}
