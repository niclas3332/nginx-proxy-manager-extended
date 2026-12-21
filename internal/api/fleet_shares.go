package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

const shareKinds = "certificate,dns_credential,access_list,notify_channel,allow_list,rules,fleet_blocks"

type fleetShareStatusBody struct {
	InstanceID string   `json:"instance_id"`
	Name       string   `json:"name" doc:"Name of the instance"`
	Status     string   `json:"status" enum:"copied,pending,skipped,not_shared,offline" doc:"copied: the instance holds the copy; pending: shared, not copied yet; skipped: the instance could not take it (reason); not_shared: not shared with this instance; offline: shared, the instance is not connected or runs another npme version (no sync)"`
	Reason     string   `json:"reason,omitempty" doc:"Why the instance skipped the object (also set on copied when the copy keeps an older name)"`
	UsedBy     []string `json:"used_by" doc:"Domains of the hosts on the instance that use the copy (certificates and access lists, state of the last sync)"`
	CopyID     string   `json:"copy_id,omitempty" doc:"ID of the copy on the instance (with copied): the ID a host, certificate or rule there uses"`
}

type fleetShareBody struct {
	Kind      string                 `json:"kind" enum:"certificate,dns_credential,access_list,notify_channel,allow_list,rules,fleet_blocks"`
	ID        string                 `json:"id" doc:"Object ID; always allow_list for the scanner allow list, rules for the blocking rules and fleet_blocks for the fleet blocks"`
	Name      string                 `json:"name"`
	Mode      string                 `json:"mode" enum:"none,all,selected" doc:"none: shared with no instance; all: with every instance (also instances added later); selected: with the instances listed. Notification channels, the scanner allow list and the blocking rules default to all, the others to none."`
	Instances []string               `json:"instances" doc:"Instance IDs; only with mode selected"`
	Shareable bool                   `json:"shareable" doc:"false for a certificate that is neither uploaded nor DNS-01: it can only have mode none"`
	Status    []fleetShareStatusBody `json:"status" doc:"State on every instance"`
}

type listFleetSharesOutput struct {
	Body struct {
		Shares []fleetShareBody `json:"shares"`
	}
}

type fleetShareRefInput struct {
	Kind string `path:"kind" enum:"certificate,dns_credential,access_list,notify_channel,allow_list,rules,fleet_blocks"`
	ID   string `path:"id"`
}

type getFleetShareOutput struct {
	Body struct {
		Share fleetShareBody `json:"share"`
	}
}

type updateFleetShareInput struct {
	clientInfo
	Kind   string `path:"kind" enum:"certificate,dns_credential,access_list,notify_channel,allow_list,rules,fleet_blocks"`
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate (including the in-use check) without saving"`
	Body   struct {
		Mode      string   `json:"mode" enum:"none,all,selected"`
		Instances []string `json:"instances,omitempty" maxItems:"1000" doc:"Instance IDs; only with mode selected"`
	}
}

type updateFleetShareOutput struct {
	Body struct {
		Share  fleetShareBody `json:"share"`
		DryRun bool           `json:"dry_run"`
	}
}

// shareScopes returns the read and write scope of a share kind.
func shareScopes(kind string) (read, write authz.Scope) {
	switch kind {
	case fleet.KindAccessList:
		return authz.ScopeHostsRead, authz.ScopeHostsWrite
	case fleet.KindChannel:
		return authz.ScopeNotificationsRead, authz.ScopeNotificationsWrite
	case fleet.KindAllowList, fleet.KindRules:
		return authz.ScopeLogsRead, authz.ScopeSettingsWrite
	case fleet.KindFleetBlocks:
		return authz.ScopeLogsRead, authz.ScopeScannerWrite
	}
	return authz.ScopeCertsRead, authz.ScopeCertsWrite
}

// canShareKind reports whether p holds the scope for objects of the kind (access lists: on all hosts; the others
// have only global grants).
func canShareKind(p authz.Principal, kind string, scope authz.Scope) bool {
	if kind == fleet.KindAccessList {
		return p.Can(scope, authz.KindHost, "*")
	}
	return p.Can(scope, authz.KindAll, "*")
}

func fleetShareOut(v fleet.ShareView) fleetShareBody {
	b := fleetShareBody{Kind: v.Kind, ID: v.ID, Name: v.Name, Mode: v.Mode, Instances: orEmpty(v.Instances), Shareable: v.Shareable,
		Status: make([]fleetShareStatusBody, 0, len(v.Status))}
	for _, s := range v.Status {
		b.Status = append(b.Status, fleetShareStatusBody{InstanceID: s.InstanceID, Name: s.Name, Status: s.Status, Reason: s.Reason,
			UsedBy: orEmpty(s.UsedBy), CopyID: s.CopyID})
	}
	return b
}

// shareObject reads one object of the kind; a missing object is 404 not_found.
func shareObject(ctx context.Context, d Deps, kind, id string) (fleet.ShareObject, error) {
	switch kind {
	case fleet.KindCertificate:
		c, err := d.Certs.GetCertificate(ctx, id)
		if err != nil {
			return fleet.ShareObject{}, certsError(ctx, d.Log, err)
		}
		return fleet.ShareObject{Kind: kind, ID: c.ID, Name: c.Name, Shareable: fleet.CertShareable(c)}, nil
	case fleet.KindDNSCredential:
		c, err := d.Certs.GetDNSCredential(ctx, id)
		if err != nil {
			return fleet.ShareObject{}, certsError(ctx, d.Log, err)
		}
		return fleet.ShareObject{Kind: kind, ID: c.ID, Name: c.Name, Shareable: true}, nil
	case fleet.KindAccessList:
		a, err := d.Proxy.GetAccessList(ctx, id)
		if err != nil {
			return fleet.ShareObject{}, proxyError(ctx, d.Log, err, "not_found")
		}
		return fleet.ShareObject{Kind: kind, ID: a.ID, Name: a.Name, Shareable: true}, nil
	case fleet.KindChannel:
		c, _, err := d.Notify.GetChannel(ctx, id)
		if err != nil {
			return fleet.ShareObject{}, notifyError(ctx, d.Log, err)
		}
		return fleet.ShareObject{Kind: kind, ID: c.ID, Name: c.Name, Shareable: true}, nil
	case fleet.KindAllowList:
		if id != fleet.AllowListObject {
			return fleet.ShareObject{}, Err(http.StatusNotFound, "not_found", "Not found.", "The scanner allow list has the ID allow_list.")
		}
		return allowListShareObject(), nil
	case fleet.KindRules:
		if id != fleet.RulesObject {
			return fleet.ShareObject{}, Err(http.StatusNotFound, "not_found", "Not found.", "The blocking rules have the ID rules.")
		}
		return rulesShareObject(), nil
	case fleet.KindFleetBlocks:
		if id != fleet.FleetBlocksObject {
			return fleet.ShareObject{}, Err(http.StatusNotFound, "not_found", "Not found.", "The fleet blocks have the ID fleet_blocks.")
		}
		return fleetBlocksShareObject(), nil
	}
	return fleet.ShareObject{}, Err(http.StatusNotFound, "not_found", "Not found.", "Kinds: "+shareKinds+".")
}

func allowListShareObject() fleet.ShareObject {
	return fleet.ShareObject{Kind: fleet.KindAllowList, ID: fleet.AllowListObject, Name: fleet.AllowListName, Shareable: true}
}

func rulesShareObject() fleet.ShareObject {
	return fleet.ShareObject{Kind: fleet.KindRules, ID: fleet.RulesObject, Name: fleet.RulesName, Shareable: true}
}

func fleetBlocksShareObject() fleet.ShareObject {
	return fleet.ShareObject{Kind: fleet.KindFleetBlocks, ID: fleet.FleetBlocksObject, Name: fleet.FleetBlocksName, Shareable: true}
}

// shareObjects lists every object of the kinds p may read, in the order certificates, DNS credentials, access lists,
// notification channels, the scanner allow list, the blocking rules, the fleet blocks.
func shareObjects(ctx context.Context, d Deps, p authz.Principal) ([]fleet.ShareObject, error) {
	var out []fleet.ShareObject
	if canShareKind(p, fleet.KindCertificate, authz.ScopeCertsRead) {
		list, err := d.Certs.ListCertificates(ctx)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		for _, c := range list {
			out = append(out, fleet.ShareObject{Kind: fleet.KindCertificate, ID: c.ID, Name: c.Name, Shareable: fleet.CertShareable(c)})
		}
		creds, err := d.Certs.ListDNSCredentials(ctx)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		for _, c := range creds {
			out = append(out, fleet.ShareObject{Kind: fleet.KindDNSCredential, ID: c.ID, Name: c.Name, Shareable: true})
		}
	}
	if canShareKind(p, fleet.KindAccessList, authz.ScopeHostsRead) {
		list, err := d.Proxy.ListAccessLists(ctx)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "not_found")
		}
		for _, a := range list {
			out = append(out, fleet.ShareObject{Kind: fleet.KindAccessList, ID: a.ID, Name: a.Name, Shareable: true})
		}
	}
	if canShareKind(p, fleet.KindChannel, authz.ScopeNotificationsRead) {
		list, err := d.Notify.ListChannels(ctx)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		for _, c := range list {
			out = append(out, fleet.ShareObject{Kind: fleet.KindChannel, ID: c.ID, Name: c.Name, Shareable: true})
		}
	}
	if canShareKind(p, fleet.KindAllowList, authz.ScopeLogsRead) {
		out = append(out, allowListShareObject())
	}
	if canShareKind(p, fleet.KindRules, authz.ScopeLogsRead) {
		out = append(out, rulesShareObject())
	}
	if canShareKind(p, fleet.KindFleetBlocks, authz.ScopeLogsRead) {
		out = append(out, fleetBlocksShareObject())
	}
	return out, nil
}

// forgetShare removes the share row of an object that was deleted (committed: the error is nil or only the nginx
// reload after the commit failed). A failure is only logged: the controller prunes such rows at the next sync.
func forgetShare(ctx context.Context, d Deps, kind, id string, dryRun bool, err error) {
	if d.Fleet == nil || dryRun || (err != nil && !errors.Is(err, certs.ErrReloadFailed) && !errors.Is(err, proxy.ErrActivateFailed)) {
		return
	}
	if ferr := d.Fleet.ForgetShare(ctx, kind, id); ferr != nil {
		d.Log.Warn("fleet: remove the share choice of a deleted object", "kind", kind, "error", ferr)
	}
}

// registerFleetShares registers the share choice operations of a controller. begin is registerFleet's: the fleet
// service, settings:write on all resources and no fleet principal.
func registerFleetShares(h huma.API, d Deps, begin func(ctx context.Context, ip string) (*fleet.Service, authz.Principal, context.Context, error)) {
	meta := OpMeta{Scope: authz.ScopeSettingsWrite}

	Register(h, huma.Operation{
		OperationID: "list-fleet-shares", Method: http.MethodGet, Path: "/api/v1/fleet/shares",
		Summary: "List the share choices", Tags: []string{"fleet"},
		Description: "Every certificate, DNS credential, access list and notification channel of this controller, its scanner allow list (kind allow_list, ID allow_list), its blocking rules (kind rules, ID rules) and its fleet blocks (kind fleet_blocks, ID fleet_blocks) with its share choice " +
			"and its state on every instance (state of the last sync). Kinds whose read scope the caller lacks are left out. Controller only (409 fleet_wrong_role).",
	}, meta, func(ctx context.Context, _ *struct{}) (*listFleetSharesOutput, error) {
		s, p, ctx, err := begin(ctx, "")
		if err != nil {
			return nil, err
		}
		if err := s.RequireController(ctx); err != nil { // the role first: no object lists on an instance
			return nil, fleetError(ctx, d, err)
		}
		objs, err := shareObjects(ctx, d, p)
		if err != nil {
			return nil, err
		}
		views, err := s.Shares(ctx, objs)
		if err != nil {
			return nil, fleetError(ctx, d, err)
		}
		out := &listFleetSharesOutput{}
		out.Body.Shares = make([]fleetShareBody, 0, len(views))
		for _, v := range views {
			out.Body.Shares = append(out.Body.Shares, fleetShareOut(v))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-fleet-share", Method: http.MethodGet, Path: "/api/v1/fleet/shares/{kind}/{id}",
		Summary: "Get the share choice of an object", Tags: []string{"fleet"},
		Description: "Needs the read scope of the kind too (certs:read, hosts:read for access lists, notifications:read, logs:read for the allow list, the blocking rules and the fleet blocks). Controller only.",
	}, meta, func(ctx context.Context, in *fleetShareRefInput) (*getFleetShareOutput, error) {
		s, p, ctx, err := begin(ctx, "")
		if err != nil {
			return nil, err
		}
		read, _ := shareScopes(in.Kind)
		if !canShareKind(p, in.Kind, read) {
			return nil, missingScope(read)
		}
		if err := s.RequireController(ctx); err != nil {
			return nil, fleetError(ctx, d, err)
		}
		obj, err := shareObject(ctx, d, in.Kind, in.ID)
		if err != nil {
			return nil, err
		}
		views, err := s.Shares(ctx, []fleet.ShareObject{obj})
		if err != nil {
			return nil, fleetError(ctx, d, err)
		}
		out := &getFleetShareOutput{}
		out.Body.Share = fleetShareOut(views[0])
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-fleet-share", Method: http.MethodPut, Path: "/api/v1/fleet/shares/{kind}/{id}",
		Summary: "Change the share choice of an object", Tags: []string{"fleet"},
		Description: "Shares the object with no instance, every instance or the selected ones; instances run their copies read-only. " +
			"Needs the write scope of the kind too (certs:write, hosts:write for access lists, notifications:write; the allow list and the blocking rules need only settings:write, the fleet blocks scanner:write). " +
			"The scanner allow list (kind allow_list, ID allow_list) is the fleet allow list; it always applies on the controller, the choice picks the instances. " +
			"The blocking rules (kind rules, ID rules) are the controller's scanner rules; an instance uses them instead of its own while its fleet token holds settings:write on all resources and may turn single rules off (update-scanner-rule-overrides). " +
			"The fleet blocks (kind fleet_blocks, ID fleet_blocks; default all) are the blocks of this controller for all instances; an instance applies them while its fleet token holds scanner:write on all resources. " +
			"Only uploaded or DNS-01 certificates can be shared (else 422 invalid_input). Removing an instance whose copy a host there uses is 409 in_use " +
			"(the instance is asked when it is online, else its last reported state counts). Controller only. Recorded in the audit log as fleet.share_updated.",
	}, meta, func(ctx context.Context, in *updateFleetShareInput) (*updateFleetShareOutput, error) {
		s, p, ctx, err := begin(ctx, in.ip)
		if err != nil {
			return nil, err
		}
		_, write := shareScopes(in.Kind)
		if !canShareKind(p, in.Kind, write) {
			return nil, missingScope(write)
		}
		if err := s.RequireController(ctx); err != nil {
			return nil, fleetError(ctx, d, err)
		}
		obj, err := shareObject(ctx, d, in.Kind, in.ID)
		if err != nil {
			return nil, err
		}
		v, err := s.UpdateShare(ctx, p, obj, in.Body.Mode, in.Body.Instances, in.DryRun)
		if err != nil {
			return nil, fleetError(ctx, d, err)
		}
		out := &updateFleetShareOutput{}
		out.Body.Share, out.Body.DryRun = fleetShareOut(v), in.DryRun
		return out, nil
	})
}
