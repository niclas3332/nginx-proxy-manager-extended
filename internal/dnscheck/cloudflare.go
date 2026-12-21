package dnscheck

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/cfapi"
)

// Cloudflare reads the records of a zone through the Cloudflare API with the linked credentials (read-only). Errors
// are fixed texts (cfapi): never a token, URL or answer body.
type Cloudflare struct {
	// Clients are the linked credentials, tried in order until one sees the zone.
	Clients []*cfapi.Client

	mu    sync.Mutex
	zones map[string]cfZone
}

type cfZone struct {
	client *cfapi.Client
	id     string
	name   string
}

// Linked reports whether a credential is linked.
func (cf *Cloudflare) Linked() bool { return cf != nil && len(cf.Clients) > 0 }

var errCFZone = errors.New("no linked Cloudflare credential can read this zone")

// zone returns the client, ID and name of the zone that holds name (the longest label suffix that is a zone, so a
// delegated sub-zone wins: cfapi.ZoneFor), asking each linked credential in turn (cached for this check).
func (cf *Cloudflare) zone(ctx context.Context, name string) (cfZone, error) {
	cf.mu.Lock()
	z, ok := cf.zones[name]
	cf.mu.Unlock()
	if ok {
		return z, nil
	}
	var firstErr error
	for _, c := range cf.Clients {
		got, err := c.ZoneFor(ctx, name)
		if err != nil {
			if firstErr == nil && !errors.Is(err, cfapi.ErrNotFound) {
				firstErr = err
			}
			continue
		}
		z = cfZone{client: c, id: got.ID, name: strings.ToLower(got.Name)}
		cf.mu.Lock()
		if cf.zones == nil {
			cf.zones = map[string]cfZone{}
		}
		cf.zones[name] = z
		cf.mu.Unlock()
		return z, nil
	}
	if firstErr != nil {
		return cfZone{}, firstErr
	}
	return cfZone{}, errCFZone
}

// Records returns the origin addresses of name as the Cloudflare zone that holds it has them (A/AAAA contents; a CNAME
// target is resolved with r) and whether one of the records is proxied. A name without records falls back to the
// zone's wildcard record one level up. No records at all is no error (empty list).
func (cf *Cloudflare) Records(ctx context.Context, name string, r Resolver) ([]netip.Addr, bool, error) {
	z, err := cf.zone(ctx, name)
	if err != nil {
		return nil, false, err
	}
	names := []string{name}
	if i := strings.IndexByte(name, '.'); i > 0 && !strings.HasPrefix(name, "*.") && name != z.name {
		names = append(names, "*"+name[i:])
	}
	for _, n := range names {
		recs, err := z.client.ListRecords(ctx, z.id, n)
		if err != nil {
			return nil, false, err
		}
		var out []netip.Addr
		proxied, found := false, false
		for _, rec := range recs {
			switch rec.Type {
			case "A", "AAAA":
				if a, err := netip.ParseAddr(rec.Content); err == nil {
					out = append(out, a)
					found = true
					proxied = proxied || rec.Proxied
				}
			case "CNAME":
				found = true
				proxied = proxied || rec.Proxied
				target := strings.TrimSuffix(strings.ToLower(rec.Content), ".")
				for _, network := range []string{"ip4", "ip6"} {
					lctx, cancel := context.WithTimeout(ctx, LookupTimeout)
					a, err := r.LookupNetIP(lctx, network, target)
					cancel()
					if err == nil {
						out = append(out, a...)
					}
				}
			}
		}
		if found {
			return out, proxied, nil
		}
	}
	return nil, false, nil
}
