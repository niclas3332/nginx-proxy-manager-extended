package api

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

type networkInputBody struct {
	Name  string   `json:"name" minLength:"1" example:"Office"`
	CIDRs []string `json:"cidrs" example:"[\"10.1.0.0/16\"]"`
}

type networkEntityBody struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CIDRs     []string  `json:"cidrs"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type networkChangeOutput struct {
	Status int
	Body   struct {
		Network networkEntityBody `json:"network"`
		Diff    string            `json:"diff" doc:"Unified diff of the nginx config; empty if nothing changed"`
		DryRun  bool              `json:"dry_run"`
	}
}

type listNetworksOutput struct {
	Body struct {
		Networks []networkEntityBody `json:"networks"`
	}
}

type getNetworkOutput struct {
	Body struct {
		Network networkEntityBody `json:"network"`
	}
}

type createNetworkInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate and render the change without saving it"`
	Body   networkInputBody
}

type updateNetworkInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate and render the change without saving it"`
	Body   networkInputBody
}

func networkModel(b networkInputBody) hosts.Network {
	return hosts.Network{Name: b.Name, CIDRs: slices.Clone(b.CIDRs)}
}

func networkEntityResponse(n hosts.Network) networkEntityBody {
	return networkEntityBody{
		ID: n.ID, Name: n.Name, CIDRs: append([]string{}, n.CIDRs...), CreatedAt: n.CreatedAt, UpdatedAt: n.UpdatedAt,
	}
}

func networkChange(res proxy.Result[hosts.Network]) *networkChangeOutput {
	out := &networkChangeOutput{Status: http.StatusOK}
	out.Body.Network = networkEntityResponse(res.Item)
	out.Body.Diff, out.Body.DryRun = res.Diff, res.DryRun
	return out
}

func registerNetworks(h huma.API, d Deps) {
	const nf = "network_not_found"
	Register(h, huma.Operation{
		OperationID: "list-networks", Method: http.MethodGet, Path: "/api/v1/networks",
		Summary: "List networks", Tags: []string{"networks"},
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, _ *struct{}) (*listNetworksOutput, error) {
		all, err := d.Proxy.ListNetworks(ctx)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := &listNetworksOutput{}
		out.Body.Networks = make([]networkEntityBody, 0, len(all))
		for _, n := range all {
			out.Body.Networks = append(out.Body.Networks, networkEntityResponse(n))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-network", Method: http.MethodGet, Path: "/api/v1/networks/{id}",
		Summary: "Get a network", Tags: []string{"networks"},
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, in *objectIDInput) (*getNetworkOutput, error) {
		n, err := d.Proxy.GetNetwork(ctx, in.ID)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := &getNetworkOutput{}
		out.Body.Network = networkEntityResponse(n)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-network", Method: http.MethodPost, Path: "/api/v1/networks",
		Summary:       "Create a network",
		Description:   "Answers 201, or 200 with dry_run=true (nothing is saved). The response has the nginx config diff.",
		Tags:          []string{"networks"},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeHostsWrite}, func(ctx context.Context, in *createNetworkInput) (*networkChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsWrite, authz.KindHost, "*") {
			return nil, missingScope(authz.ScopeHostsWrite)
		}
		res, err := d.Proxy.CreateNetwork(ctx, actorOf(ctx, in.ip), networkModel(in.Body), in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := networkChange(res)
		if !in.DryRun {
			out.Status = http.StatusCreated
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-network", Method: http.MethodPut, Path: "/api/v1/networks/{id}",
		Summary: "Replace a network", Description: "The body replaces the whole network. The ID in the path wins. A network the admin host uses also needs settings:write.",
		Tags: []string{"networks"},
	}, OpMeta{Scope: authz.ScopeHostsWrite}, func(ctx context.Context, in *updateNetworkInput) (*networkChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsWrite, authz.KindHost, "*") {
			return nil, missingScope(authz.ScopeHostsWrite)
		}
		if err := adminRefScope(ctx, d, p, func(h hosts.Host) bool { return slices.Contains(h.Network.NetworkIDs, in.ID) }); err != nil {
			return nil, err
		}
		res, err := d.Proxy.UpdateNetwork(ctx, actorOf(ctx, in.ip), in.ID, networkModel(in.Body), in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		return networkChange(res), nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-network", Method: http.MethodDelete, Path: "/api/v1/networks/{id}",
		Summary: "Delete a network", Description: "Answers 409 in_use while a host uses the network. A network the admin host uses also needs settings:write.",
		Tags: []string{"networks"},
	}, OpMeta{Scope: authz.ScopeHostsDelete}, func(ctx context.Context, in *mutateObjectIDInput) (*networkChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsDelete, authz.KindHost, "*") {
			return nil, missingScope(authz.ScopeHostsDelete)
		}
		if err := adminRefScope(ctx, d, p, func(h hosts.Host) bool { return slices.Contains(h.Network.NetworkIDs, in.ID) }); err != nil {
			return nil, err
		}
		res, err := d.Proxy.DeleteNetwork(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		return networkChange(res), nil
	})
}
