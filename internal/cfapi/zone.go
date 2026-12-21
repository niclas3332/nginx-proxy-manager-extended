package cfapi

import (
	"context"
	"errors"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// ZoneCandidates returns the names a zone of name can have, longest first: name itself (without a leading "*."),
// then each parent down to the registrable domain (example.com). A delegated sub-zone (dev.example.com as its own
// zone) is found before its parent. Empty for a name without a registrable domain (a single label, a public suffix).
func ZoneCandidates(name string) []string {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	name = strings.TrimPrefix(name, "*.")
	reg, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil || !strings.Contains(reg, ".") {
		return nil
	}
	var out []string
	for n := name; ; {
		out = append(out, n)
		if n == reg {
			return out
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return out
		}
		n = n[i+1:]
	}
}

// ZoneFor returns the zone that holds name: the first of ZoneCandidates the credential can see. ErrNotFound when
// none.
func (c *Client) ZoneFor(ctx context.Context, name string) (Zone, error) {
	for _, cand := range ZoneCandidates(name) {
		z, err := c.ZoneByName(ctx, cand)
		if err == nil {
			return z, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return Zone{}, err
		}
	}
	return Zone{}, ErrNotFound
}
