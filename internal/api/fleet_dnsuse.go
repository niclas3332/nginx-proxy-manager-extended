package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

// Waits of use-dns-credential-on-instance for the copy (like the web pickers: fleetPick.ts).
var (
	dnsUseCopyTimeout = 30 * time.Second
	dnsUseSettle      = 5 * time.Second
	dnsUsePoll        = time.Second
)

type useDNSCredentialInput struct {
	clientInfo
	ID       string `path:"id" doc:"DNS credential of this controller (provider cloudflare)"`
	Instance string `path:"instance" doc:"Instance ID"`
	DryRun   bool   `query:"dry_run" doc:"Only check: nothing is shared or linked"`
}

type useDNSCredentialOutput struct {
	Body struct {
		CopyID string `json:"copy_id,omitempty" doc:"ID of the credential's copy on the instance (empty on a dry run before the copy exists)"`
		Shared bool   `json:"shared" doc:"The share choice was widened to the instance (dry run: would be)"`
		Linked bool   `json:"linked" doc:"The copy is used for DNS management on the instance (false on a dry run)"`
		DryRun bool   `json:"dry_run"`
	}
}

// instanceCall runs one request of this API in process as p and returns the status and body.
func instanceCall(ctx context.Context, root *rootHandler, p authz.Principal, method, target string, body any) (int, []byte) {
	ctx = WithBaseURL(WithInProcessPrincipal(ctx, p), BaseURL(ctx))
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return http.StatusInternalServerError, nil
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.RemoteAddr = "127.0.0.1:0"
	w := &bufferWriter{header: http.Header{}, status: http.StatusOK}
	root.h.ServeHTTP(w, req)
	return w.status, bytes.TrimSpace(w.body.Bytes())
}

// registerFleetDNSUse registers use-dns-credential-on-instance on a controller: share a Cloudflare credential with an
// instance and use its copy there for DNS management, in one call (the web host form does the same inside Save).
func registerFleetDNSUse(h huma.API, d Deps, begin func(ctx context.Context, ip string) (*fleet.Service, authz.Principal, context.Context, error), root *rootHandler) {
	Register(h, huma.Operation{
		OperationID: "use-dns-credential-on-instance", Method: http.MethodPost, Path: "/api/v1/fleet/dns-credentials/{id}/use-on/{instance}",
		Summary: "Use a controller DNS credential for DNS management on an instance", Tags: []string{"fleet"},
		Description: "Shares the Cloudflare DNS credential with the instance (widens its share choice, like update-fleet-share), waits up to 30 s " +
			"for its copy there and turns DNS management on for the copy on the instance (set-dns-credential-management through the fleet proxy). " +
			"Then create-host / update-host on the instance can keep the records of domains in the credential's zones (dns field). " +
			"Needs settings:write and certs:write on all resources. Controller only. A copy that does not arrive: 409 fleet_share_failed " +
			"(the instance skipped it or is offline) or 504 fleet_share_timeout (call again: the copy is then used). Recorded as fleet.share_updated " +
			"(controller) and dns_credential.dns_management_updated (instance).",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *useDNSCredentialInput) (*useDNSCredentialOutput, error) {
		s, p, ctx, err := begin(ctx, in.ip)
		if err != nil {
			return nil, err
		}
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		if err := s.RequireController(ctx); err != nil {
			return nil, fleetError(ctx, d, err)
		}
		cred, err := d.Certs.GetDNSCredential(ctx, in.ID)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		if cred.Provider != "cloudflare" {
			return nil, Err(http.StatusUnprocessableEntity, "invalid_input", "DNS management works only with Cloudflare DNS credentials.",
				"Choose a DNS credential with provider cloudflare.")
		}
		obj, err := shareObject(ctx, d, fleet.KindDNSCredential, in.ID)
		if err != nil {
			return nil, err
		}
		views, err := s.Shares(ctx, []fleet.ShareObject{obj})
		if err != nil {
			return nil, fleetError(ctx, d, err)
		}
		v := views[0]
		st, ok := shareStatus(v, in.Instance)
		if !ok {
			return nil, Err(http.StatusNotFound, "not_found", "There is no instance with this ID.", "List the instances with get-fleet.")
		}
		out := &useDNSCredentialOutput{}
		out.Body.DryRun = in.DryRun
		included := v.Mode == fleet.ShareAll || (v.Mode == fleet.ShareSelected && slices.Contains(v.Instances, in.Instance))
		if !included {
			inst := append(slices.Clone(v.Instances), in.Instance)
			if v.Mode != fleet.ShareSelected {
				inst = []string{in.Instance}
			}
			if v, err = s.UpdateShare(ctx, p, obj, fleet.ShareSelected, inst, in.DryRun); err != nil {
				return nil, fleetError(ctx, d, err)
			}
			out.Body.Shared = true
		}
		if in.DryRun {
			if st.Status == "copied" {
				out.Body.CopyID = st.CopyID
			}
			return out, nil
		}
		copyID, err := waitForCopy(ctx, d, s, obj, in.Instance, cred.Name)
		if err != nil {
			return nil, err
		}
		out.Body.CopyID = copyID
		target := "/api/v1/fleet/instances/" + url.PathEscape(in.Instance) + "/api/v1/dns-credentials/" + url.PathEscape(copyID) + "/dns-management"
		status, raw := instanceCall(ctx, root, p, http.MethodPut, target, map[string]bool{"enabled": true})
		if status/100 != 2 {
			var pr Problem
			if json.Unmarshal(raw, &pr) == nil && pr.Code != "" {
				return nil, Err(status, pr.Code, "The credential's copy is on the instance, but turning DNS management on failed: "+pr.Detail, pr.Hint)
			}
			return nil, Err(http.StatusBadGateway, "fleet_instance_error", "The credential's copy is on the instance, but turning DNS management on failed.",
				"Call set-dns-credential-management on the instance (MCP instance argument) with the copy_id.")
		}
		out.Body.Linked = true
		return out, nil
	})
}

func shareStatus(v fleet.ShareView, instance string) (fleet.ShareInstanceStatus, bool) {
	for _, st := range v.Status {
		if st.InstanceID == instance {
			return st, true
		}
	}
	return fleet.ShareInstanceStatus{}, false
}

// waitForCopy waits until the instance reports its copy of the shared object (like shareAndUse of the web pickers).
func waitForCopy(ctx context.Context, d Deps, s *fleet.Service, obj fleet.ShareObject, instance, name string) (string, error) {
	start := time.Now()
	for {
		views, err := s.Shares(ctx, []fleet.ShareObject{obj})
		if err != nil {
			return "", fleetError(ctx, d, err)
		}
		st, _ := shareStatus(views[0], instance)
		waited := time.Since(start)
		switch {
		case st.Status == "copied" && st.CopyID != "":
			return st.CopyID, nil
		case st.Status == "offline" || (st.Status == "skipped" && waited >= dnsUseSettle):
			reason := st.Reason
			if st.Status == "offline" {
				reason = "the instance is offline or runs another npme version"
			}
			return "", Err(http.StatusConflict, "fleet_share_failed",
				"The DNS credential \""+name+"\" is shared with "+st.Name+", but there is no copy: "+reason+".",
				"Fix the reason (the Fleet page shows the sync state) and call again.")
		case waited >= dnsUseCopyTimeout:
			return "", Err(http.StatusGatewayTimeout, "fleet_share_timeout",
				"The DNS credential \""+name+"\" is shared with "+st.Name+", but its copy did not arrive within 30 seconds.",
				"Call again in a moment: the copy is then used.")
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(dnsUsePoll):
		}
	}
}
