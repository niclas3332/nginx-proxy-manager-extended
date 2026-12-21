package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnscheck"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnsmgmt"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// hostDNSBody is the optional dns field of create-host and update-host: the DNS records of the host's domains, kept
// by the same sync as sync-host-dns after a successful save.
type hostDNSBody struct {
	Manage  bool                `json:"manage" doc:"true: after the save, create or update an A/AAAA record for every domain in a zone used for DNS management (comment npme:<instance>:<host id>) and delete this host's records of domains it no longer has. false: no DNS change (same as leaving dns out)"`
	Proxied *bool               `json:"proxied,omitempty" doc:"Cloudflare's proxy for every record. Omitted: keep the setting of the record that is there (a new record: off)"`
	Address string              `json:"address,omitempty" maxLength:"64" example:"192.0.2.10" doc:"The address the records point to (IPv4 = A, IPv6 = AAAA). Omitted: the first public address of this instance (get-public-addresses, IPv4 first)"`
	Domains []hostDNSDomainBody `json:"domains,omitempty" maxItems:"100" doc:"Settings of single domains (others use proxied above)"`
}

type hostDNSDomainBody struct {
	Domain  string `json:"domain" maxLength:"253" example:"www.example.com"`
	Proxied *bool  `json:"proxied,omitempty" doc:"Cloudflare's proxy for this domain's record. Omitted: dns.proxied"`
	Replace bool   `json:"replace,omitempty" doc:"Update a record npme did not create (or another host's) that is in the way; it becomes this host's record. Tunnel records are never replaced"`
}

// hostDNSAbout is the part of the host operations' descriptions about the dns field.
const hostDNSAbout = " With dns.manage=true (needs certs:write on all resources) npme also keeps the host's DNS records after the save: " +
	"the same sync as sync-host-dns, on the zones of this instance's DNS credentials used for DNS management; the answer lists them in dns " +
	"(dry_run: the planned changes, nothing written). A DNS failure does not undo the save: the answer has the warning dns_failed. " +
	"Without dns (or manage false) nothing in DNS changes."

// hostDNSCheck refuses a dns field the caller may not use or that is invalid, before the host is saved.
func hostDNSCheck(ctx context.Context, d Deps, b *hostDNSBody) error {
	if b == nil || !b.Manage {
		return nil
	}
	if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
		return err
	}
	if d.DNS == nil {
		return dnsUnavailable()
	}
	if b.Address != "" {
		a, err := netip.ParseAddr(strings.TrimSpace(b.Address))
		if err != nil || a.Zone() != "" || a.Is4In6() {
			return Err(http.StatusUnprocessableEntity, "invalid_input", "dns.address must be an IPv4 or IPv6 address.",
				"Send the public address the domains should point to, or leave it out.")
		}
	}
	return nil
}

// hostDNSAddress is the address the records point to: dns.address, else the first public address of this instance.
func hostDNSAddress(ctx context.Context, d Deps, b *hostDNSBody) string {
	if a := strings.TrimSpace(b.Address); a != "" {
		return a
	}
	_, all := ownAddrs(ctx, d)
	var list []string
	for _, a := range all {
		list = append(list, a.Addr)
	}
	list = dnscheck.PublicOnly(list)
	slices.SortStableFunc(list, func(x, y string) int {
		return boolInt(strings.Contains(x, ":")) - boolInt(strings.Contains(y, ":"))
	})
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// hostDNSSync runs the DNS sync of a saved (or dry-run) host. A failure is a warning: the host is saved.
func hostDNSSync(ctx context.Context, d Deps, ip string, h hosts.Host, b *hostDNSBody, dryRun bool) ([]dnsHostChangeBody, []hostWarningBody) {
	if b == nil || !b.Manage || d.DNS == nil {
		return nil, nil
	}
	addr := hostDNSAddress(ctx, d, b)
	if addr == "" && !dryRun {
		return nil, []hostWarningBody{{Code: "dns_failed",
			Message: "DNS records not changed: npme knows no public address of this instance. Send dns.address."}}
	}
	over := map[string]hostDNSDomainBody{}
	for _, x := range b.Domains {
		over[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(x.Domain), "."))] = x
	}
	sync := dnsmgmt.HostSync{HostID: h.ID, Instance: "local", Prune: true}
	if h.Kind != hosts.KindStream {
		for _, dom := range h.Domains {
			in := dnsmgmt.HostRecordInput{Domain: dom, Content: addr}
			proxied := b.Proxied
			if o, ok := over[strings.ToLower(dom)]; ok {
				in.Replace = o.Replace
				if o.Proxied != nil {
					proxied = o.Proxied
				}
			}
			in.Proxied, in.KeepProxied = proxied != nil && *proxied, proxied == nil
			sync.Records = append(sync.Records, in)
		}
	}
	changes, err := d.DNS.SyncHost(ctx, dnsActor(ctx, ip), sync, dryRun)
	out := dnsHostChanges(changes)
	if err != nil {
		msg := "DNS records not changed: "
		if len(changes) > 0 {
			msg = "DNS records only partly changed: "
		}
		var prov *dnsmgmt.ProviderError
		var verr *hosts.ValidationError
		switch {
		case errors.As(err, &prov):
			msg += "the DNS provider refused or failed: " + prov.Msg
		case errors.Is(err, dnsmgmt.ErrRateLimited):
			msg += "too many DNS record changes (at most 30 per minute); save the host again in a minute."
		case errors.As(err, &verr), errors.Is(err, hosts.ErrInvalid):
			msg += err.Error()
		default:
			d.Log.Error("host dns sync", "host", h.ID, "error", err)
			msg += "internal error."
		}
		return out, []hostWarningBody{{Code: "dns_failed", Message: msg}}
	}
	var unmanaged []string
	for _, c := range changes {
		if c.Action == dnsmgmt.ActionSkip && c.Reason == dnsmgmt.ReasonNoZone {
			unmanaged = append(unmanaged, c.Domain)
		}
	}
	if len(unmanaged) > 0 {
		return out, []hostWarningBody{{Code: "dns_zone_unmanaged", Message: "No DNS credential used for DNS management on this instance " +
			"reaches the zone of " + strings.Join(unmanaged, ", ") + ", so npme set no record for it. Fix: on the fleet controller, " +
			"list-dns-zones shows the Cloudflare credential that reaches the zone; use-dns-credential-on-instance shares it with this " +
			"instance and links it in one call (MCP use_dns_credential_on_instance), then save the host again. Outside a fleet: " +
			"add a Cloudflare credential here and turn on set-dns-credential-management."}}
	}
	return out, nil
}

// hostDNSDelete deletes (dry run: lists) the records npme keeps for a deleted host. A failure is a warning.
func hostDNSDelete(ctx context.Context, d Deps, ip, hostID string, dryRun bool) ([]dnsHostChangeBody, []hostWarningBody) {
	recs, err := d.DNS.DeleteHostRecords(ctx, dnsActor(ctx, ip), hostID, dryRun)
	out := make([]dnsHostChangeBody, 0, len(recs))
	for _, r := range recs {
		rb := dnsRecordResponse(r)
		out = append(out, dnsHostChangeBody{Domain: r.Name, Type: r.Type, Action: dnsmgmt.ActionDelete,
			ZoneID: r.Zone.ID, ZoneName: r.Zone.Name, Record: &rb})
	}
	if err != nil {
		msg := "DNS records not deleted: "
		var prov *dnsmgmt.ProviderError
		switch {
		case errors.As(err, &prov):
			msg += "the DNS provider refused or failed: " + prov.Msg
		case errors.Is(err, dnsmgmt.ErrRateLimited):
			msg += "too many DNS record changes (at most 30 per minute); delete them with delete-host-dns-records in a minute."
		default:
			d.Log.Error("host dns delete", "host", hostID, "error", err)
			msg += "internal error."
		}
		return out, []hostWarningBody{{Code: "dns_failed", Message: msg}}
	}
	return out, nil
}
