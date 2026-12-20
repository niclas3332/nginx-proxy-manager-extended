package api

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

type accessUserInput struct {
	Username string `json:"username" example:"alice"`
	Password string `json:"password,omitempty" doc:"Plain text, hashed by the server. On update: omit to keep the stored password of the user with this username."`
}

type accessUserBody struct {
	Username string `json:"username"`
}

type ipRuleBody struct {
	Action string `json:"action" example:"allow" doc:"allow or deny"`
	CIDR   string `json:"cidr" example:"192.168.0.0/16"`
}

type accessListInputBody struct {
	Name     string            `json:"name" minLength:"1" example:"Staff"`
	Satisfy  string            `json:"satisfy" example:"all" doc:"all or any"`
	PassAuth bool              `json:"pass_auth" required:"false" doc:"Pass the Authorization header to the upstream"`
	Users    []accessUserInput `json:"users,omitempty"`
	Rules    []ipRuleBody      `json:"rules,omitempty"`
}

type accessListBody struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	Satisfy   string           `json:"satisfy"`
	PassAuth  bool             `json:"pass_auth"`
	Users     []accessUserBody `json:"users" doc:"Usernames only; passwords and hashes are never returned"`
	Rules     []ipRuleBody     `json:"rules"`
	CreatedAt time.Time        `json:"created_at"`
	UpdatedAt time.Time        `json:"updated_at"`
	// FleetManaged is set on list and get answers only.
	FleetManaged bool `json:"fleet_managed,omitempty" doc:"true for a copy shared by the fleet controller: change it there (else 409 fleet_managed)"`
}

type accessListChangeOutput struct {
	Status int
	Body   struct {
		AccessList accessListBody `json:"access_list"`
		Diff       string         `json:"diff" doc:"Unified diff of the nginx config; empty if nothing changed"`
		DryRun     bool           `json:"dry_run"`
	}
}

type listAccessListsOutput struct {
	Body struct {
		AccessLists []accessListBody `json:"access_lists"`
	}
}

type getAccessListOutput struct {
	Body struct {
		AccessList accessListBody `json:"access_list"`
	}
}

type objectIDInput struct {
	ID string `path:"id"`
}

type mutateObjectIDInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate and render the change without saving it"`
}

type createAccessListInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate and render the change without saving it"`
	Body   accessListInputBody
}

type updateAccessListInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate and render the change without saving it"`
	Body   accessListInputBody
}

func accessListModel(b accessListInputBody) hosts.AccessList {
	al := hosts.AccessList{Name: b.Name, Satisfy: b.Satisfy, PassAuth: b.PassAuth}
	for _, u := range b.Users {
		al.Users = append(al.Users, hosts.BasicUser{Username: u.Username, Password: u.Password})
	}
	for _, r := range b.Rules {
		al.Rules = append(al.Rules, hosts.IPRule{Action: r.Action, CIDR: r.CIDR})
	}
	return al
}

func accessListResponse(a hosts.AccessList) accessListBody {
	b := accessListBody{
		ID: a.ID, Name: a.Name, Satisfy: a.Satisfy, PassAuth: a.PassAuth, CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
		Users: make([]accessUserBody, 0, len(a.Users)), Rules: make([]ipRuleBody, 0, len(a.Rules)),
	}
	for _, u := range a.Users {
		b.Users = append(b.Users, accessUserBody{Username: u.Username})
	}
	for _, r := range a.Rules {
		b.Rules = append(b.Rules, ipRuleBody{Action: r.Action, CIDR: r.CIDR})
	}
	return b
}

func accessListChange(res proxy.Result[hosts.AccessList]) *accessListChangeOutput {
	out := &accessListChangeOutput{Status: http.StatusOK}
	out.Body.AccessList = accessListResponse(res.Item)
	out.Body.Diff, out.Body.DryRun = res.Diff, res.DryRun
	return out
}

func registerAccessLists(h huma.API, d Deps) {
	const nf = "access_list_not_found"
	Register(h, huma.Operation{
		OperationID: "list-access-lists", Method: http.MethodGet, Path: "/api/v1/access-lists",
		Summary: "List access lists", Tags: []string{"access-lists"},
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, _ *struct{}) (*listAccessListsOutput, error) {
		all, err := d.Proxy.ListAccessLists(ctx)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := &listAccessListsOutput{}
		out.Body.AccessLists = make([]accessListBody, 0, len(all))
		for _, a := range all {
			b := accessListResponse(a)
			b.FleetManaged = d.Proxy.FleetManaged(ctx, fleetapply.KindAccessList, a.ID)
			out.Body.AccessLists = append(out.Body.AccessLists, b)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-access-list", Method: http.MethodGet, Path: "/api/v1/access-lists/{id}",
		Summary: "Get an access list", Tags: []string{"access-lists"},
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, in *objectIDInput) (*getAccessListOutput, error) {
		a, err := d.Proxy.GetAccessList(ctx, in.ID)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := &getAccessListOutput{}
		out.Body.AccessList = accessListResponse(a)
		out.Body.AccessList.FleetManaged = d.Proxy.FleetManaged(ctx, fleetapply.KindAccessList, a.ID)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-access-list", Method: http.MethodPost, Path: "/api/v1/access-lists",
		Summary:       "Create an access list",
		Description:   "Answers 201, or 200 with dry_run=true (nothing is saved). The response has the nginx config diff.",
		Tags:          []string{"access-lists"},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeHostsWrite}, func(ctx context.Context, in *createAccessListInput) (*accessListChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsWrite, authz.KindHost, "*") {
			return nil, missingScope(authz.ScopeHostsWrite)
		}
		res, err := d.Proxy.CreateAccessList(ctx, actorOf(ctx, in.ip), accessListModel(in.Body), in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := accessListChange(res)
		if !in.DryRun {
			out.Status = http.StatusCreated
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-access-list", Method: http.MethodPut, Path: "/api/v1/access-lists/{id}",
		Summary:     "Replace an access list",
		Description: "The body replaces the whole list. The ID in the path wins. A user without password keeps the stored password of the same username. A list the admin host uses also needs settings:write.",
		Tags:        []string{"access-lists"},
	}, OpMeta{Scope: authz.ScopeHostsWrite}, func(ctx context.Context, in *updateAccessListInput) (*accessListChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsWrite, authz.KindHost, "*") {
			return nil, missingScope(authz.ScopeHostsWrite)
		}
		if err := adminRefScope(ctx, d, p, func(h hosts.Host) bool { return h.AccessListID == in.ID }); err != nil {
			return nil, err
		}
		res, err := d.Proxy.UpdateAccessList(ctx, actorOf(ctx, in.ip), in.ID, accessListModel(in.Body), in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		return accessListChange(res), nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-access-list", Method: http.MethodDelete, Path: "/api/v1/access-lists/{id}",
		Summary: "Delete an access list", Description: "Answers 409 in_use while a host uses the list. A list the admin host uses also needs settings:write.",
		Tags: []string{"access-lists"},
	}, OpMeta{Scope: authz.ScopeHostsDelete}, func(ctx context.Context, in *mutateObjectIDInput) (*accessListChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsDelete, authz.KindHost, "*") {
			return nil, missingScope(authz.ScopeHostsDelete)
		}
		if err := adminRefScope(ctx, d, p, func(h hosts.Host) bool { return h.AccessListID == in.ID }); err != nil {
			return nil, err
		}
		res, err := d.Proxy.DeleteAccessList(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		forgetShare(ctx, d, fleetapply.KindAccessList, in.ID, in.DryRun, err)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		return accessListChange(res), nil
	})
}
