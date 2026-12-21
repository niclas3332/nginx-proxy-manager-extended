package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnsmgmt"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const dnsTag = "dns"

const dnsAbout = " DNS management uses the DNS credentials with \"Use for DNS management\" turned on (Cloudflare only). " +
	"npme marks the records it creates in the record comment (npme, or npme:<installation id>:<host id> for a host, with the ID of " +
	"this npme installation) and changes other records (also another installation's host records) only with confirm=true; records of a Cloudflare Tunnel (CNAME to *.cfargotunnel.com) are never changed (409 dns_record_protected)."

const dnsWriteLimit = " At most 20 DNS operations per minute per user or token and 30 per instance (429 rate_limited); a host sync or a host's " +
	"record delete counts as one operation, however many records it changes (a host sync changes at most 50 records, else 422 invalid_input)."

func dnsUnavailable() error {
	return Err(http.StatusServiceUnavailable, "dns_unavailable", "DNS management is not available.", "Try again later.")
}

// dnsError maps an error of the DNS management to an API problem.
func dnsError(ctx context.Context, log *slog.Logger, err error) error {
	var verr *hosts.ValidationError
	var perr *dnsmgmt.ProtectedError
	var prov *dnsmgmt.ProviderError
	switch {
	case errors.As(err, &perr):
		hint := "Send confirm=true to change a record npme did not create."
		if perr.Reason == "tunnel" {
			hint = "Change Cloudflare Tunnel records in the Cloudflare dashboard or with cloudflared."
		}
		return Err(http.StatusConflict, "dns_record_protected", perr.Error(), hint)
	case errors.As(err, &prov):
		return Err(http.StatusBadGateway, "dns_provider_error", "The DNS provider refused or failed: "+prov.Msg,
			"Check the DNS credential (its token needs Zone:Read and DNS:Edit) and try again.")
	case errors.Is(err, dnsmgmt.ErrZoneNotFound):
		return Err(http.StatusNotFound, "dns_zone_not_found", err.Error(),
			"List the zones with list-dns-zones; turn on \"Use for DNS management\" on the DNS credential that reaches the zone.")
	case errors.Is(err, dnsmgmt.ErrRecordNotFound):
		return Err(http.StatusNotFound, "dns_record_not_found", err.Error(), "List the records again; it may have been deleted at the provider.")
	case errors.Is(err, dnsmgmt.ErrRateLimited):
		return huma.ErrorWithHeaders(Err(http.StatusTooManyRequests, "rate_limited",
			"Too many DNS changes: at most 20 operations per minute per user or token, 30 per instance.", "Wait a minute and try again."),
			http.Header{"Retry-After": {"60"}})
	case errors.Is(err, dnsmgmt.ErrTooManyChanges):
		return Err(http.StatusUnprocessableEntity, "invalid_input", err.Error()+".",
			"Send fewer records per sync-host-dns call (split the host's domains into several calls), or remove the stale records first with delete-dns-record.")
	case errors.Is(err, dnsmgmt.ErrUnsupported):
		return Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(), "Use a DNS credential with provider cloudflare.")
	case errors.As(err, &verr), errors.Is(err, hosts.ErrInvalid):
		return Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(), "Fix the field named in the detail and send the request again.")
	case errors.Is(err, hosts.ErrNotFound):
		return Err(http.StatusNotFound, "not_found", "Not found.", "List the DNS credentials to find the ID.")
	}
	if p, ok := contextProblem(log, "dns management", err); ok {
		return p
	}
	log.Error("dns management", "error", err)
	return internalError()
}

func dnsActor(ctx context.Context, ip string) dnsmgmt.Actor {
	p, _ := authz.FromContext(ctx)
	return dnsmgmt.Actor{Principal: p, IP: ip}
}

type dnsZoneBody struct {
	ID             string `json:"id" doc:"Zone ID of the provider"`
	Name           string `json:"name" example:"example.com"`
	Status         string `json:"status,omitempty" doc:"Zone status at the provider (active, pending, …)"`
	CredentialID   string `json:"credential_id" doc:"The DNS credential that reaches the zone"`
	CredentialName string `json:"credential_name"`
}

type dnsCredentialStateBody struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Error    string `json:"error,omitempty" doc:"Why the zones of this credential are missing (without credential values)"`
}

type listDNSZonesOutput struct {
	Body struct {
		Zones       []dnsZoneBody            `json:"zones"`
		Credentials []dnsCredentialStateBody `json:"credentials" doc:"The DNS credentials used for DNS management"`
	}
}

type dnsRecordBody struct {
	ID                string     `json:"id"`
	ZoneID            string     `json:"zone_id"`
	ZoneName          string     `json:"zone_name"`
	Type              string     `json:"type" example:"A"`
	Name              string     `json:"name" example:"www.example.com"`
	Content           string     `json:"content" example:"192.0.2.10"`
	Proxied           bool       `json:"proxied" doc:"Traffic goes through Cloudflare's proxy"`
	Proxiable         bool       `json:"proxiable" doc:"Cloudflare can proxy this record"`
	TTL               int        `json:"ttl" doc:"Seconds; 1 = automatic"`
	Comment           string     `json:"comment,omitempty"`
	Managed           bool       `json:"managed" doc:"This npme installation keeps the record (comment npme, npme:<its installation id>:<host id>, or a legacy npme:local:<host id> of one of its hosts); only these are changed without confirm"`
	HostID            string     `json:"host_id,omitempty" doc:"The host of this installation the record belongs to (its host records only)"`
	Installation      string     `json:"installation,omitempty" doc:"The npme installation named in a host record's comment (npme:<installation>:<host id>; local = a legacy marker written before installation IDs)"`
	OtherInstallation bool       `json:"other_installation,omitempty" doc:"A host record this installation does not keep: another npme installation's, or a legacy npme:local: marker of a host this installation does not have. npme never takes or prunes it (only with confirm or replace)"`
	Tunnel            bool       `json:"tunnel" doc:"CNAME to *.cfargotunnel.com: served by a Cloudflare Tunnel, npme never changes it"`
	Editable          bool       `json:"editable" doc:"npme can change this record (A, AAAA, CNAME or TXT and no tunnel)"`
	ModifiedAt        *time.Time `json:"modified_at,omitempty"`
}

func dnsRecordResponse(r dnsmgmt.ZoneRecord) dnsRecordBody {
	inst, host := r.Owner()
	b := dnsRecordBody{ID: r.ID, ZoneID: r.Zone.ID, ZoneName: r.Zone.Name, Type: r.Type, Name: r.Name, Content: r.Content,
		Proxied: r.Proxied, Proxiable: r.Proxiable, TTL: r.TTL, Comment: r.Comment, Managed: r.Mine,
		HostID: r.Host, Installation: inst, OtherInstallation: host != "" && r.Host == "", Tunnel: r.Tunnel()}
	switch r.Type {
	case "A", "AAAA", "CNAME", "TXT":
		b.Editable = !b.Tunnel
	}
	if !r.ModifiedOn.IsZero() {
		t := r.ModifiedOn.UTC()
		b.ModifiedAt = &t
	}
	return b
}

func dnsRecordsResponse(list []dnsmgmt.ZoneRecord) []dnsRecordBody {
	out := make([]dnsRecordBody, 0, len(list))
	for _, r := range list {
		out = append(out, dnsRecordResponse(r))
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.ZoneName != b.ZoneName {
			return a.ZoneName < b.ZoneName
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Type < b.Type
	})
	return out
}

type dnsZoneErrorBody struct {
	ZoneID   string `json:"zone_id"`
	ZoneName string `json:"zone_name"`
	Error    string `json:"error"`
}

type listDNSRecordsInput struct {
	Zone string `query:"zone" maxLength:"64" doc:"Only this zone (ID from list-dns-zones); default every zone"`
}

type listDNSRecordsOutput struct {
	Body struct {
		Records []dnsRecordBody    `json:"records"`
		Errors  []dnsZoneErrorBody `json:"errors" doc:"Zones whose records could not be read"`
	}
}

type dnsRecordInputBody struct {
	Type    string `json:"type" enum:"A,AAAA,CNAME,TXT"`
	Name    string `json:"name" maxLength:"253" example:"www" doc:"Full name (www.example.com), a name inside the zone (www) or @ for the zone itself"`
	Content string `json:"content" maxLength:"2048" example:"192.0.2.10" doc:"IPv4 address (A), IPv6 address (AAAA), target name (CNAME) or text (TXT)"`
	TTL     int    `json:"ttl,omitempty" doc:"Seconds, 60–86400; 1 or omitted = automatic (proxied records are always automatic)"`
	Proxied bool   `json:"proxied,omitempty" doc:"Through Cloudflare's proxy (A, AAAA and CNAME only)"`
}

func (b dnsRecordInputBody) model() dnsmgmt.RecordInput {
	return dnsmgmt.RecordInput{Type: b.Type, Name: b.Name, Content: b.Content, TTL: b.TTL, Proxied: b.Proxied}
}

type dnsRecordChangeOutput struct {
	Status int
	Body   struct {
		Record dnsRecordBody `json:"record"`
		DryRun bool          `json:"dry_run"`
	}
}

func dnsRecordChange(status int, r dnsmgmt.ZoneRecord, dryRun bool) *dnsRecordChangeOutput {
	out := &dnsRecordChangeOutput{Status: status}
	out.Body.Record, out.Body.DryRun = dnsRecordResponse(r), dryRun
	return out
}

type createDNSRecordInput struct {
	clientInfo
	Zone   string `path:"zone" maxLength:"64"`
	DryRun bool   `query:"dry_run" doc:"Check the record without creating it"`
	Body   dnsRecordInputBody
}

type dnsRecordRefInput struct {
	clientInfo
	Zone    string `path:"zone" maxLength:"64"`
	ID      string `path:"id" maxLength:"64"`
	DryRun  bool   `query:"dry_run" doc:"Check the change without making it"`
	Confirm bool   `query:"confirm" doc:"Change a record npme did not create (else 409 dns_record_protected)"`
}

type updateDNSRecordInput struct {
	clientInfo
	Zone    string `path:"zone" maxLength:"64"`
	ID      string `path:"id" maxLength:"64"`
	DryRun  bool   `query:"dry_run" doc:"Check the change without making it"`
	Confirm bool   `query:"confirm" doc:"Change a record npme did not create (else 409 dns_record_protected)"`
	Body    dnsRecordInputBody
}

type setDNSRecordProxiedInput struct {
	clientInfo
	Zone    string `path:"zone" maxLength:"64"`
	ID      string `path:"id" maxLength:"64"`
	DryRun  bool   `query:"dry_run" doc:"Check the change without making it"`
	Confirm bool   `query:"confirm" doc:"Change a record npme did not create (else 409 dns_record_protected)"`
	Body    struct {
		Proxied bool `json:"proxied"`
	}
}

type dnsHostRecordInputBody struct {
	Domain  string `json:"domain" maxLength:"253" example:"www.example.com"`
	Content string `json:"content,omitempty" maxLength:"64" example:"192.0.2.10" doc:"The public address of the instance that serves the host: IPv4 = A record, IPv6 = AAAA record. Required unless dry_run"`
	Proxied *bool  `json:"proxied,omitempty" doc:"Through Cloudflare's proxy. Omitted: keep the setting of the record that is there (a new record: off)"`
	Replace bool   `json:"replace,omitempty" doc:"Update a record npme did not create (or another host's) that is in the way; it becomes this host's record. Tunnel records are never replaced"`
}

type syncHostDNSInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Only plan: nothing is changed (host_id and content may be empty)"`
	Body   struct {
		HostID   string                   `json:"host_id,omitempty" maxLength:"36" doc:"The host (required unless dry_run)"`
		Instance string                   `json:"host_instance,omitempty" maxLength:"36" doc:"Deprecated: only local or this installation's ID. The record comment always carries this installation's ID; in a fleet run the sync on the instance that serves the host"`
		Records  []dnsHostRecordInputBody `json:"records" maxItems:"100"`
		Prune    bool                     `json:"prune,omitempty" doc:"Also delete this host's records whose domain and type are not in records"`
	}
}

type dnsHostChangeBody struct {
	Domain    string          `json:"domain"`
	Type      string          `json:"type"`
	Action    string          `json:"action" enum:"create,update,unchanged,delete,skip,keep" doc:"keep: a record of a domain the host no longer has stays, because the caller may not delete DNS records"`
	Reason    string          `json:"reason,omitempty" enum:"no_zone,tunnel,foreign,other_host,delete_not_allowed,points_already" doc:"skip: no_zone = no zone of a credential used for DNS management holds the domain; tunnel = served by a Cloudflare Tunnel (also a wildcard tunnel record one level up), npme leaves it alone; foreign / other_host = a record npme did not create or another host's record is in the way (send replace=true to update it). keep: delete_not_allowed = deleting needs certs:delete on all resources. unchanged: points_already = a record npme did not create (at the name, or a wildcard one level up) already points to the wanted private address, npme leaves it"`
	Note      string          `json:"note,omitempty" enum:"proxy_off_private" doc:"proxy_off_private: the record is never proxied by Cloudflare, because it points to a private address or the host is only for private networks (Cloudflare cannot reach a LAN address)"`
	ZoneID    string          `json:"zone_id,omitempty"`
	ZoneName  string          `json:"zone_name,omitempty"`
	Record    *dnsRecordBody  `json:"record,omitempty" doc:"The record after the change, the deleted one, or the one in the way (skip)"`
	Conflicts []dnsRecordBody `json:"conflicts,omitempty" doc:"Records in the way (skip), or records left next to the replaced one"`
}

type syncHostDNSOutput struct {
	Body struct {
		Changes []dnsHostChangeBody `json:"changes"`
		DryRun  bool                `json:"dry_run"`
	}
}

func dnsHostChanges(list []dnsmgmt.HostChange) []dnsHostChangeBody {
	out := make([]dnsHostChangeBody, 0, len(list))
	for _, c := range list {
		b := dnsHostChangeBody{Domain: c.Domain, Type: c.Type, Action: c.Action, Reason: c.Reason, Note: c.Note}
		var zi dnsmgmt.ZoneInfo
		if c.Zone != nil {
			zi = *c.Zone
			b.ZoneID, b.ZoneName = zi.ID, zi.Name
			r := dnsRecordResponse(dnsmgmt.ZoneRecord{Record: c.Record, Zone: zi})
			b.Record = &r
		}
		for _, x := range c.Conflicts {
			b.Conflicts = append(b.Conflicts, dnsRecordResponse(dnsmgmt.ZoneRecord{Record: x, Zone: zi}))
		}
		out = append(out, b)
	}
	return out
}

type hostDNSRecordsInput struct {
	HostID string `path:"host_id" maxLength:"36"`
}

type hostDNSRecordsOutput struct {
	Body struct {
		Records []dnsRecordBody    `json:"records"`
		Errors  []dnsZoneErrorBody `json:"errors"`
	}
}

type deleteHostDNSRecordsInput struct {
	clientInfo
	HostID string `path:"host_id" maxLength:"36"`
	DryRun bool   `query:"dry_run" doc:"List the records that would be deleted"`
}

type deleteHostDNSRecordsOutput struct {
	Body struct {
		Records []dnsRecordBody `json:"records" doc:"The deleted records"`
		DryRun  bool            `json:"dry_run"`
	}
}

type setDNSManagementInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Check the request without saving (the provider is not asked)"`
	Body   struct {
		Enabled bool `json:"enabled" doc:"Use this credential for DNS management: its zones and records show on the DNS page and hosts can keep their records there"`
	}
}

type setDNSManagementOutput struct {
	Body struct {
		Enabled bool `json:"enabled"`
		DryRun  bool `json:"dry_run"`
	}
}

func zoneErrors(errs []dnsmgmt.ZoneError) []dnsZoneErrorBody {
	out := make([]dnsZoneErrorBody, 0, len(errs))
	for _, e := range errs {
		out = append(out, dnsZoneErrorBody{ZoneID: e.Zone.ID, ZoneName: e.Zone.Name, Error: e.Error})
	}
	return out
}

func registerDNS(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "list-dns-zones", Method: http.MethodGet, Path: "/api/v1/dns/zones",
		Summary: "List the DNS zones", Tags: []string{dnsTag},
		Description: "The zones of every DNS credential used for DNS management (a zone two credentials reach is listed once). " +
			"credentials names those credentials with the reason their zones are missing." + dnsAbout,
	}, OpMeta{Scope: authz.ScopeCertsRead}, func(ctx context.Context, _ *struct{}) (*listDNSZonesOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsRead); err != nil {
			return nil, err
		}
		if d.DNS == nil {
			return nil, dnsUnavailable()
		}
		zones, creds, err := d.DNS.Zones(ctx)
		if err != nil {
			return nil, dnsError(ctx, d.Log, err)
		}
		out := &listDNSZonesOutput{}
		out.Body.Zones = make([]dnsZoneBody, 0, len(zones))
		for _, z := range zones {
			out.Body.Zones = append(out.Body.Zones, dnsZoneBody{ID: z.ID, Name: z.Name, Status: z.Status, CredentialID: z.CredentialID, CredentialName: z.CredentialName})
		}
		out.Body.Credentials = make([]dnsCredentialStateBody, 0, len(creds))
		for _, c := range creds {
			out.Body.Credentials = append(out.Body.Credentials, dnsCredentialStateBody{ID: c.ID, Name: c.Name, Provider: c.Provider, Error: c.Error})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-dns-records", Method: http.MethodGet, Path: "/api/v1/dns/records",
		Summary: "List DNS records", Tags: []string{dnsTag},
		Description: "The records of one zone or of every zone (read from the provider, cached 15 s). managed = npme created it; " +
			"tunnel = Cloudflare Tunnel record, never changed." + dnsAbout,
	}, OpMeta{Scope: authz.ScopeCertsRead}, func(ctx context.Context, in *listDNSRecordsInput) (*listDNSRecordsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsRead); err != nil {
			return nil, err
		}
		if d.DNS == nil {
			return nil, dnsUnavailable()
		}
		recs, errs, err := d.DNS.Records(ctx, in.Zone)
		if err != nil {
			return nil, dnsError(ctx, d.Log, err)
		}
		out := &listDNSRecordsOutput{}
		out.Body.Records, out.Body.Errors = dnsRecordsResponse(recs), zoneErrors(errs)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-dns-record", Method: http.MethodPost, Path: "/api/v1/dns/zones/{zone}/records",
		Summary: "Create a DNS record", Tags: []string{dnsTag}, DefaultStatus: http.StatusCreated,
		Description: "Creates an A, AAAA, CNAME or TXT record marked as npme's (comment npme). Answers 201, or 200 with dry_run=true. " +
			"Recorded in the audit log as dns_record.created." + dnsWriteLimit + dnsAbout,
	}, OpMeta{Scope: authz.ScopeCertsWrite}, func(ctx context.Context, in *createDNSRecordInput) (*dnsRecordChangeOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		if d.DNS == nil {
			return nil, dnsUnavailable()
		}
		r, err := d.DNS.CreateRecord(ctx, dnsActor(ctx, in.ip), in.Zone, in.Body.model(), in.DryRun)
		if err != nil {
			return nil, dnsError(ctx, d.Log, err)
		}
		status := http.StatusCreated
		if in.DryRun {
			status = http.StatusOK
		}
		return dnsRecordChange(status, r, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "update-dns-record", Method: http.MethodPut, Path: "/api/v1/dns/zones/{zone}/records/{id}",
		Summary: "Update a DNS record", Tags: []string{dnsTag},
		Description: "Replaces type, name, content, TTL and proxied; the comment stays. A record npme did not create needs confirm=true. " +
			"Recorded as dns_record.updated." + dnsWriteLimit + dnsAbout,
	}, OpMeta{Scope: authz.ScopeCertsWrite}, func(ctx context.Context, in *updateDNSRecordInput) (*dnsRecordChangeOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		if d.DNS == nil {
			return nil, dnsUnavailable()
		}
		r, err := d.DNS.UpdateRecord(ctx, dnsActor(ctx, in.ip), in.Zone, in.ID, in.Body.model(), in.Confirm, in.DryRun)
		if err != nil {
			return nil, dnsError(ctx, d.Log, err)
		}
		return dnsRecordChange(http.StatusOK, r, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "set-dns-record-proxied", Method: http.MethodPut, Path: "/api/v1/dns/zones/{zone}/records/{id}/proxied",
		Summary: "Turn Cloudflare's proxy of a DNS record on or off", Tags: []string{dnsTag},
		Description: "A, AAAA and CNAME records only. A record npme did not create needs confirm=true. Recorded as dns_record.proxied_changed." +
			dnsWriteLimit + dnsAbout,
	}, OpMeta{Scope: authz.ScopeCertsWrite}, func(ctx context.Context, in *setDNSRecordProxiedInput) (*dnsRecordChangeOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		if d.DNS == nil {
			return nil, dnsUnavailable()
		}
		r, err := d.DNS.SetProxied(ctx, dnsActor(ctx, in.ip), in.Zone, in.ID, in.Body.Proxied, in.Confirm, in.DryRun)
		if err != nil {
			return nil, dnsError(ctx, d.Log, err)
		}
		return dnsRecordChange(http.StatusOK, r, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-dns-record", Method: http.MethodDelete, Path: "/api/v1/dns/zones/{zone}/records/{id}",
		Summary: "Delete a DNS record", Tags: []string{dnsTag},
		Description: "A record npme did not create needs confirm=true. Recorded as dns_record.deleted." + dnsWriteLimit + dnsAbout,
	}, OpMeta{Scope: authz.ScopeCertsDelete}, func(ctx context.Context, in *dnsRecordRefInput) (*dnsRecordChangeOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsDelete); err != nil {
			return nil, err
		}
		if d.DNS == nil {
			return nil, dnsUnavailable()
		}
		r, err := d.DNS.DeleteRecord(ctx, dnsActor(ctx, in.ip), in.Zone, in.ID, in.Confirm, in.DryRun)
		if err != nil {
			return nil, dnsError(ctx, d.Log, err)
		}
		return dnsRecordChange(http.StatusOK, r, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "sync-host-dns", Method: http.MethodPost, Path: "/api/v1/dns/host-sync",
		Summary: "Keep the DNS records of a host", Tags: []string{dnsTag},
		Description: "Makes the records of a host match records: creates missing A/AAAA records (comment npme:<installation id>:<host id>, " +
			"the ID of this npme installation), updates the host's records (content, proxied; a legacy npme:local:<host id> marker of the host " +
			"is rewritten to this installation's) and with prune deletes the host's records that are no longer wanted. " +
			"Never touches a tunnel record; a record this installation does not keep (also another installation's host record) or another " +
			"host's only with replace. create-host and update-host " +
			"run the same sync with their dns field after the save; use this operation for a plan or a sync without a host save. Run it on the instance " +
			"whose DNS credential reaches the zone; content is the public address of the instance that serves the host (for a host only private " +
			"networks may reach: its LAN address). A record that points to a private address, and every record of a host only private networks " +
			"may reach, is never proxied by Cloudflare (note proxy_off_private); a record npme did not create that already points to the wanted " +
			"private address (also a wildcard one level up) is left as it is (unchanged, reason points_already). " +
			"dry_run=true only plans (the host form shows the plan). Needs certs:write on all resources and hosts:write on the host " +
			"(a host of this instance, else 404 host_not_found; without host_id: hosts:write on all hosts); " +
			"prune and replace need certs:delete on all resources too." + dnsWriteLimit,
	}, OpMeta{Scope: authz.ScopeCertsWrite}, func(ctx context.Context, in *syncHostDNSInput) (*syncHostDNSOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		noProxy := false // the host is only for private networks: never proxied by Cloudflare
		if inst := in.Body.Instance; inst != "" && inst != dnsmgmt.LegacyInstallation {
			own := ""
			if d.DNS != nil {
				own, _ = d.DNS.InstallationID(ctx)
			}
			if inst != own {
				return nil, Err(http.StatusUnprocessableEntity, "invalid_input",
					"host_instance: npme writes its own installation ID into the record comment and keeps the records of its own hosts only.",
					"Leave host_instance out and run sync-host-dns on the instance that serves the host (in a fleet: through that instance).")
			}
		}
		if in.Body.HostID == "" {
			if !p.Can(authz.ScopeHostsWrite, authz.KindHost, "*") {
				return nil, missingScope(authz.ScopeHostsWrite)
			}
		} else {
			if !p.Can(authz.ScopeHostsWrite, authz.KindHost, in.Body.HostID) {
				return nil, missingScope(authz.ScopeHostsWrite)
			}
			if d.Proxy == nil {
				return nil, Err(http.StatusNotFound, "host_not_found", "No host has this ID.", "Use list-hosts to find the host.")
			}
			host, err := d.Proxy.GetHost(ctx, in.Body.HostID)
			if err != nil {
				return nil, proxyError(ctx, d.Log, err, "host_not_found")
			}
			noProxy = hostLocal(ctx, d, host)
		}
		replace := false
		for _, r := range in.Body.Records {
			replace = replace || r.Replace
		}
		if in.Body.Prune || replace {
			if err := requireGlobal(ctx, authz.ScopeCertsDelete); err != nil {
				return nil, err
			}
		}
		if d.DNS == nil {
			return nil, dnsUnavailable()
		}
		sync := dnsmgmt.HostSync{HostID: in.Body.HostID, Prune: in.Body.Prune}
		for _, r := range in.Body.Records {
			sync.Records = append(sync.Records, dnsmgmt.HostRecordInput{Domain: r.Domain, Content: r.Content,
				Proxied: r.Proxied != nil && *r.Proxied, KeepProxied: r.Proxied == nil, Replace: r.Replace, NoProxy: noProxy})
		}
		changes, err := d.DNS.SyncHost(ctx, dnsActor(ctx, in.ip), sync, in.DryRun)
		if err != nil {
			return nil, dnsError(ctx, d.Log, err)
		}
		out := &syncHostDNSOutput{}
		out.Body.Changes, out.Body.DryRun = dnsHostChanges(changes), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-host-dns-records", Method: http.MethodGet, Path: "/api/v1/dns/hosts/{host_id}/records",
		Summary: "List the DNS records npme keeps for a host", Tags: []string{dnsTag},
		Description: "The records this installation keeps for the host (comment npme:<installation id>:<host id>, or a legacy " +
			"npme:local:<host id> while the host exists), in every zone of the credentials used for DNS management.",
	}, OpMeta{Scope: authz.ScopeCertsRead}, func(ctx context.Context, in *hostDNSRecordsInput) (*hostDNSRecordsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsRead); err != nil {
			return nil, err
		}
		if d.DNS == nil {
			return nil, dnsUnavailable()
		}
		recs, errs, err := d.DNS.HostRecords(ctx, in.HostID)
		if err != nil {
			return nil, dnsError(ctx, d.Log, err)
		}
		out := &hostDNSRecordsOutput{}
		out.Body.Records, out.Body.Errors = dnsRecordsResponse(recs), zoneErrors(errs)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-host-dns-records", Method: http.MethodDelete, Path: "/api/v1/dns/hosts/{host_id}/records",
		Summary: "Delete the DNS records npme keeps for a host", Tags: []string{dnsTag},
		Description: "Deletes only the records this installation keeps for the host (comment npme:<installation id>:<host id>, or a legacy " +
			"npme:local:<host id> while the host exists); other records stay, also another installation's. Use it when the host is deleted. " +
			"Recorded as dns_record.deleted per record." + dnsWriteLimit,
	}, OpMeta{Scope: authz.ScopeCertsDelete}, func(ctx context.Context, in *deleteHostDNSRecordsInput) (*deleteHostDNSRecordsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsDelete); err != nil {
			return nil, err
		}
		if d.DNS == nil {
			return nil, dnsUnavailable()
		}
		recs, err := d.DNS.DeleteHostRecords(ctx, dnsActor(ctx, in.ip), in.HostID, false, in.DryRun)
		if err != nil {
			return nil, dnsError(ctx, d.Log, err)
		}
		out := &deleteHostDNSRecordsOutput{}
		out.Body.Records, out.Body.DryRun = dnsRecordsResponse(recs), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "set-dns-credential-management", Method: http.MethodPut, Path: "/api/v1/dns-credentials/{id}/dns-management",
		Summary: "Use a DNS credential for DNS management", Tags: []string{"dns-credentials"},
		Description: "Turns DNS management with this credential on or off on this instance (Cloudflare credentials only; also on a copy " +
			"the fleet controller shares). It is the same link as the Cloudflare credentials of the host DNS check (update-dns-check-settings), " +
			"at most 10. Turning it on lists the zones once to check the token (502 dns_provider_error). " +
			"Recorded as dns_credential.dns_management_updated.",
	}, OpMeta{Scope: authz.ScopeCertsWrite}, func(ctx context.Context, in *setDNSManagementInput) (*setDNSManagementOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		if d.DNS == nil {
			return nil, dnsUnavailable()
		}
		if err := d.DNS.SetLinked(ctx, dnsActor(ctx, in.ip), in.ID, in.Body.Enabled, in.DryRun); err != nil {
			return nil, dnsError(ctx, d.Log, err)
		}
		out := &setDNSManagementOutput{}
		out.Body.Enabled, out.Body.DryRun = in.Body.Enabled, in.DryRun
		return out, nil
	})
}

// dnsManaged reports which credentials are used for DNS management (empty without the service or on an error).
func dnsManaged(ctx context.Context, d Deps) map[string]bool {
	if d.DNS == nil {
		return nil
	}
	m, err := d.DNS.Linked(ctx)
	if err != nil {
		d.Log.Warn("dns management: read the linked credentials", "error", err)
		return nil
	}
	return m
}
