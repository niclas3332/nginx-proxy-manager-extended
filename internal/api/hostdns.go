package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnscheck"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnsmgmt"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// hostDNSBody is the optional dns field of create-host and update-host: the DNS records of the host's domains, kept
// by the same sync as sync-host-dns after a successful save.
type hostDNSBody struct {
	Manage  bool                `json:"manage" doc:"true: after the save, create or update an A/AAAA record for every domain in a zone used for DNS management (comment npme:<installation id>:<host id>) and delete this host's records of domains it no longer has. false: no DNS change (same as leaving dns out)"`
	Proxied *bool               `json:"proxied,omitempty" doc:"Cloudflare's proxy for every record. Omitted: keep the setting of the record that is there (a new record: off)"`
	Address string              `json:"address,omitempty" maxLength:"64" example:"192.0.2.10" doc:"The address the records point to (IPv4 = A, IPv6 = AAAA). Omitted: for a host only private networks may reach (network local or vpn, or custom networks that are all private) the LAN address of this instance (get-public-addresses lan_addresses, IPv4 first; such a host's records are never proxied by Cloudflare); else on a managed fleet instance the public address of its fleet URL (IPv4 first); on a fleet controller the public address that at least two and more than half of the reporting instances see it connect from; else (or when they do not agree, or no LAN address is known) 422 invalid_input: send it"`
	Domains []hostDNSDomainBody `json:"domains,omitempty" maxItems:"100" doc:"Settings of single domains (others use proxied above)"`
}

type hostDNSDomainBody struct {
	Domain  string `json:"domain" maxLength:"253" example:"www.example.com"`
	Proxied *bool  `json:"proxied,omitempty" doc:"Cloudflare's proxy for this domain's record. Omitted: dns.proxied"`
	Replace bool   `json:"replace,omitempty" doc:"Update a record npme did not create (or another host's) that is in the way; it becomes this host's record. Needs certs:delete on all resources (the record that was there is gone). Tunnel records are never replaced"`
}

// hostDNSAbout is the part of the host operations' descriptions about the dns field.
const hostDNSAbout = " With dns.manage=true (needs certs:write on all resources) npme also keeps the host's DNS records after the save: " +
	"the same sync as sync-host-dns, on the zones of this instance's DNS credentials used for DNS management; the answer lists them in dns " +
	"(dry_run: the planned changes, nothing written). Records of domains the host no longer has are deleted only with certs:delete on " +
	"all resources (else they stay: action keep, warning dns_records_kept); replace needs certs:delete too. " +
	"A DNS failure does not undo the save: the answer has the warning dns_failed. Without dns (or manage false) nothing in DNS changes."

// hostDNSCheck refuses a dns field the caller may not use or that is invalid, before the host h is saved, and fills in
// dns.address when it was omitted: for a host only private networks may reach the LAN address of this instance, else
// a trusted public address of itself.
func hostDNSCheck(ctx context.Context, d Deps, b *hostDNSBody, h hosts.Host) error {
	if b == nil || !b.Manage {
		return nil
	}
	domains := len(h.Domains)
	if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
		return err
	}
	if domains > dnsmgmt.MaxSyncChanges {
		return Err(http.StatusUnprocessableEntity, "invalid_input",
			fmt.Sprintf("dns.manage: a host save syncs at most %d domains (one record change each).", dnsmgmt.MaxSyncChanges),
			"Save the host without dns and sync its records in parts with sync-host-dns.")
	}
	for _, x := range b.Domains {
		if x.Replace {
			if err := requireGlobal(ctx, authz.ScopeCertsDelete); err != nil {
				return err
			}
			break
		}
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
		return nil
	}
	if hostLocal(ctx, d, h) {
		b.Address = dnscheck.FirstLAN(lanAddrs(ctx, d))
		if b.Address == "" {
			return Err(http.StatusUnprocessableEntity, "invalid_input",
				"dns.address is required: this host is only for private networks and npme knows no LAN address of this instance.",
				"Send dns.address, the LAN address of this instance the domains should point to, or store it with "+
					"update-lan-address-settings (npme cannot see it, for example in a container on a Docker bridge network).")
		}
		return nil
	}
	b.Address = hostDNSAddress(ctx, d)
	if b.Address == "" {
		return Err(http.StatusUnprocessableEntity, "invalid_input",
			"dns.address is required: npme knows no trusted public address of this instance.",
			"Send dns.address, the public address the domains should point to. get-public-addresses lists the addresses the fleet "+
				"reports; on a fleet controller npme uses one only when more than half of the reporting instances agree on it.")
	}
	return nil
}

// hostDNSAddress is the address the records point to when dns.address is omitted: on a managed instance the public
// address of its own fleet URL (IPv4 first); on a controller the public address more than half of the reporting
// instances see it connect from (one instance alone must not decide where the controller's domains point); else "".
func hostDNSAddress(ctx context.Context, d Deps) string {
	if d.Fleet == nil {
		return ""
	}
	role, err := d.Fleet.Role(ctx)
	if err != nil {
		return ""
	}
	switch role {
	case fleet.RoleController:
		c := d.Fleet.Controller()
		if c == nil {
			return ""
		}
		return majorityAddr(c.ControllerAddresses())
	case fleet.RoleManaged:
		_, all := ownAddrs(ctx, d)
		var list []string
		for _, a := range all {
			list = append(list, a.Addr)
		}
		list = dnscheck.PublicOnly(list)
		slices.SortStableFunc(list, func(x, y string) int {
			return boolInt(strings.Contains(x, ":")) - boolInt(strings.Contains(y, ":"))
		})
		if len(list) > 0 {
			return list[0]
		}
	}
	return ""
}

// majorityAddr returns the address that at least two instances report and more than half of the reports name, when
// it is public; else "" (a single report never decides).
func majorityAddr(reports []fleet.ControllerAddress) string {
	total, best := 0, fleet.ControllerAddress{}
	for _, r := range reports {
		total += r.Instances
		if r.Instances > best.Instances {
			best = r
		}
	}
	if best.Instances < 2 || best.Instances*2 <= total {
		return ""
	}
	a, err := netip.ParseAddr(best.Addr)
	if err != nil || !dnscheck.Public(a) {
		return ""
	}
	return a.WithZone("").Unmap().String()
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
	addr := strings.TrimSpace(b.Address)
	if addr == "" && !dryRun {
		return nil, []hostWarningBody{{Code: "dns_failed",
			Message: "DNS records not changed: npme knows no public address of this instance. Send dns.address."}}
	}
	over := map[string]hostDNSDomainBody{}
	for _, x := range b.Domains {
		over[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(x.Domain), "."))] = x
	}
	p, _ := authz.FromContext(ctx)
	sync := dnsmgmt.HostSync{HostID: h.ID, Prune: true, DenyDelete: !p.Can(authz.ScopeCertsDelete, authz.KindAll, "*")}
	local := hostLocal(ctx, d, h) // only private networks reach it: Cloudflare's proxy could not either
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
			in.NoProxy = local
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
			msg += "too many DNS changes (at most 20 per minute per user or token, 30 per instance); save the host again in a minute."
		case errors.Is(err, dnsmgmt.ErrTooManyChanges):
			msg += err.Error() + "; sync the records in parts with sync-host-dns."
		case errors.As(err, &verr), errors.Is(err, hosts.ErrInvalid):
			msg += err.Error()
		default:
			d.Log.Error("host dns sync", "host", h.ID, "error", err)
			msg += "internal error."
		}
		return out, []hostWarningBody{{Code: "dns_failed", Message: msg}}
	}
	var unmanaged, kept []string
	for _, c := range changes {
		if c.Action == dnsmgmt.ActionSkip && c.Reason == dnsmgmt.ReasonNoZone {
			unmanaged = append(unmanaged, c.Domain)
		}
		if c.Action == dnsmgmt.ActionKeep {
			kept = append(kept, c.Domain+" ("+c.Type+")")
		}
	}
	var warns []hostWarningBody
	if len(kept) > 0 {
		warns = append(warns, hostWarningBody{Code: "dns_records_kept", Message: "The host no longer has these domains, but their DNS " +
			"records stay because deleting DNS records needs certs:delete on all resources: " + strings.Join(kept, ", ") +
			". Delete them on the DNS page or with delete-dns-record."})
	}
	if len(unmanaged) > 0 {
		return out, append(warns, hostWarningBody{Code: "dns_zone_unmanaged", Message: "No DNS credential used for DNS management on this instance " +
			"reaches the zone of " + strings.Join(unmanaged, ", ") + ", so npme set no record for it. Fix: on the fleet controller, " +
			"list-dns-zones shows the Cloudflare credential that reaches the zone; use-dns-credential-on-instance shares it with this " +
			"instance and links it in one call (MCP use_dns_credential_on_instance), then save the host again. Outside a fleet: " +
			"add a Cloudflare credential here and turn on set-dns-credential-management."})
	}
	return out, warns
}

// hostDNSDelete deletes (dry run: lists) the records npme keeps for a deleted host. A failure is a warning.
func hostDNSDelete(ctx context.Context, d Deps, ip, hostID string, dryRun bool) ([]dnsHostChangeBody, []hostWarningBody) {
	recs, err := d.DNS.DeleteHostRecords(ctx, dnsActor(ctx, ip), hostID, true, dryRun)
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
			msg += "too many DNS changes (at most 20 per minute per user or token, 30 per instance); delete them with delete-host-dns-records in a minute."
		default:
			d.Log.Error("host dns delete", "host", hostID, "error", err)
			msg += "internal error."
		}
		return out, []hostWarningBody{{Code: "dns_failed", Message: msg}}
	}
	return out, nil
}

// hostDNSLeft is the warning dns_records_left when a host is deleted without delete_dns_records while npme keeps
// DNS records for it (only for callers with certs:read on all resources; nil otherwise or on a provider error).
func hostDNSLeft(ctx context.Context, d Deps, hostID string) *hostWarningBody {
	p, _ := authz.FromContext(ctx)
	if d.DNS == nil || !p.Can(authz.ScopeCertsRead, authz.KindAll, "*") {
		return nil
	}
	recs, _, err := d.DNS.HostRecords(ctx, hostID)
	if err != nil || len(recs) == 0 {
		return nil
	}
	names := make([]string, 0, len(recs))
	for _, r := range recs {
		names = append(names, r.Name+" ("+r.Type+")")
	}
	return &hostWarningBody{Code: "dns_records_left", Message: "npme keeps DNS records for this host that still point at its address: " +
		strings.Join(names, ", ") + ". Delete them with delete-host-dns-records (or delete the host with delete_dns_records=true)."}
}
