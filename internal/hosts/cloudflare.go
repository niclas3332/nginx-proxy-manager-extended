package hosts

import (
	_ "embed"
	"fmt"
	"net/netip"
	"strings"
)

//go:embed cloudflare_ips.txt
var cloudflareIPsFile string

// CloudflareRanges are the Cloudflare IPv4 and IPv6 prefixes embedded at build time.
var CloudflareRanges = mustParseCloudflareRanges(cloudflareIPsFile)

// MaxCloudflareRanges is the most prefixes a Cloudflare range set may have.
const MaxCloudflareRanges = 500

// ParseCloudflareRanges parses a body with one CIDR prefix per line. Blank lines are ignored,
// every other line must be a valid prefix, and 1..500 prefixes are required.
func ParseCloudflareRanges(body string) ([]string, error) {
	var out []string
	for i, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: not a CIDR prefix", i+1)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("line %d: catch-all prefix is not allowed", i+1)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("line %d: prefix has host bits set", i+1)
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no prefixes found")
	}
	if len(out) > MaxCloudflareRanges {
		return nil, fmt.Errorf("too many prefixes (%d, max %d)", len(out), MaxCloudflareRanges)
	}
	return out, nil
}

func mustParseCloudflareRanges(body string) []string {
	r, err := ParseCloudflareRanges(body)
	if err != nil {
		panic("hosts: embedded cloudflare_ips.txt is invalid: " + err.Error())
	}
	return r
}
