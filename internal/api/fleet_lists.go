package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

// localInstance is the ID of this instance in the fleet lists and the instance selector.
const localInstance = "local"

// fleetJSON is an answer of an instance embedded as JSON data (validated JSON, never raw text). Its schema is
// empty (any JSON), so the web types it unknown.
type fleetJSON json.RawMessage

// MarshalJSON writes the embedded JSON as it is.
func (j fleetJSON) MarshalJSON() ([]byte, error) {
	if len(j) == 0 {
		return []byte("null"), nil
	}
	return j, nil
}

// Schema implements huma.SchemaProvider: any JSON.
func (fleetJSON) Schema(huma.Registry) *huma.Schema { return &huma.Schema{} }

type fleetEntryBody struct {
	ID        string     `json:"id" doc:"local for this instance, else the instance ID"`
	Name      string     `json:"name"`
	State     string     `json:"state" enum:"online,offline,stale,version_mismatch,pending" doc:"stale: connected, but the cached list is older than 150 s or its last fetch failed; pending (live operations): the instance has not answered within the budget and nothing is cached yet, ask again in about 2 s"`
	FetchedAt *time.Time `json:"fetched_at,omitempty" doc:"When the answer was fetched (lists only)"`
	Error     string     `json:"error,omitempty" doc:"Why the body is missing or old: missing_scope (the caller lacks the read scope on all resources), not_fetched, instance_missing_scope (the instance does not give this controller the right), list_too_large, instance_unreachable, instance_offline, instance_timeout, response_too_large, invalid_answer, instance_outdated (another npme version and the query has filter conditions or a traffic class) or the instance's problem code"`
	Body      fleetJSON  `json:"body,omitempty" doc:"The operation's answer on this instance"`
	Stale     bool       `json:"stale,omitempty" doc:"Live operations: body is an older answer from the controller's cache (the instance did not answer within the budget, its fetch failed or it is offline); as_of tells its age"`
	AsOf      int64      `json:"as_of,omitempty" doc:"Live operations: when the instance gave body (unix ms)"`
}

type fleetEntriesOutput struct {
	Body struct {
		Instances []fleetEntryBody `json:"instances"`
	}
}

type fleetLocalBody struct {
	ID   string `json:"id" enum:"local"`
	Name string `json:"name"`
}

type fleetSelectorInstance struct {
	ID         string        `json:"id"`
	Name       string        `json:"name"`
	State      string        `json:"state" enum:"online,offline,connecting,version_mismatch"`
	Version    string        `json:"version"`
	Compatible bool          `json:"compatible" doc:"Same major.minor version as this controller (writes allowed)"`
	Since      *time.Time    `json:"since,omitempty" doc:"When the current state began"`
	LastSeenAt *time.Time    `json:"last_seen_at,omitempty"`
	UIURL      string        `json:"ui_url" doc:"The instance's own UI"`
	Health     *fleet.Health `json:"health,omitempty"`
	Addresses  fleetAddrBody `json:"addresses" doc:"The instance's public addresses as this controller sees them; they are never blocked in the fleet (automatic fleet addresses)"`
}

// fleetAddrBody are the public addresses of an instance.
type fleetAddrBody struct {
	Peer string     `json:"peer" doc:"The address the controller's last connection reached (empty before the first connection)"`
	URL  []string   `json:"url" doc:"The addresses of the host of the instance's URL: the IP address itself, or its A/AAAA answers (last good answer)"`
	At   *time.Time `json:"at,omitempty" doc:"Time of the last connection"`
}

func fleetAddrs(p fleet.PublicAddrs) fleetAddrBody {
	b := fleetAddrBody{Peer: p.Peer, URL: orEmpty(p.URL)}
	if p.At > 0 {
		t := time.UnixMilli(p.At).UTC()
		b.At = &t
	}
	return b
}

type fleetInstancesOutput struct {
	Body struct {
		Role      string                  `json:"role" enum:"off,controller,managed"`
		Local     fleetLocalBody          `json:"local"`
		Instances []fleetSelectorInstance `json:"instances" doc:"Empty unless this instance is a controller and the caller has scopes on all resources"`
	}
}

type fleetListInput struct {
	r         *http.Request
	Operation string `path:"operation" maxLength:"64" doc:"A cached list operation, for example list-hosts"`
	Instance  string `query:"instance" maxLength:"100" doc:"all (default), local or an instance ID"`
}

// Resolve keeps the request: the local entry is an in-process call with its address.
func (in *fleetListInput) Resolve(ctx huma.Context) []error {
	in.r, _ = humago.Unwrap(ctx)
	return nil
}

type fleetLiveInput struct {
	r         *http.Request
	query     url.Values
	Operation string `path:"operation" maxLength:"64" doc:"A live operation, for example get-analytics-summary"`
	Instance  string `query:"instance" maxLength:"100" doc:"all (default), local or an instance ID"`
	Dimension string `query:"dimension" maxLength:"64" pattern:"^[a-z_]+$" doc:"The {dimension} path parameter of get-analytics-top and get-analytics-values"`
	Cursors   string `query:"cursors" maxLength:"8192" doc:"Paging: a JSON object of instance ID (or local) to cursor; only the instances it names are asked"`
}

// Resolve keeps the request and its query: every parameter except instance, cursors and dimension is the
// operation's own query and is passed on as it is.
func (in *fleetLiveInput) Resolve(ctx huma.Context) []error {
	in.r, _ = humago.Unwrap(ctx)
	u := ctx.URL()
	in.query = u.Query()
	for _, k := range []string{"instance", "cursors", "dimension"} {
		delete(in.query, k)
	}
	return nil
}

// fleetCaller returns the caller of a fleet list operation; a fleet principal (a controller acting here) may not
// use them.
func fleetCaller(ctx context.Context) (authz.Principal, error) {
	p, _ := authz.FromContext(ctx)
	if p.Kind == authz.PrincipalFleet {
		return p, Err(http.StatusForbidden, "session_required",
			"This operation is only available to a logged-in user.", "Open the instance's own UI; a controller cannot use it.")
	}
	return p, nil
}

// fleetRemote reports whether the remote instances take part: this instance is a controller and the caller has
// scopes on all resources. Without the fleet service (OpenAPI export, tests) only the local entry is answered.
func fleetRemote(ctx context.Context, d Deps, p authz.Principal) (bool, error) {
	if d.Fleet == nil || len(authz.GlobalScopes(p)) == 0 {
		return false, nil
	}
	role, err := d.Fleet.Role(ctx)
	if err != nil {
		return false, fleetError(ctx, d, err)
	}
	return role == fleet.RoleController, nil
}

func localName(ctx context.Context, d Deps) string {
	if d.Fleet == nil {
		return "npme"
	}
	return d.Fleet.Name(ctx)
}

// localCall runs a GET of this API in process as the caller (with the outer request's address and user agent) and
// returns its JSON answer or the problem code.
func localCall(ctx context.Context, root *rootHandler, outer *http.Request, p authz.Principal, target string) (json.RawMessage, string) {
	return localCallBody(ctx, root, outer, p, target, nil)
}

// localCallBody is localCall with a JSON body: body nil = GET, else POST with body.
func localCallBody(ctx context.Context, root *rootHandler, outer *http.Request, p authz.Principal, target string, body []byte) (json.RawMessage, string) {
	ctx = WithBaseURL(WithInProcessPrincipal(ctx, p), BaseURL(ctx))
	method, rd := http.MethodGet, io.Reader(http.NoBody)
	if body != nil {
		method, rd = http.MethodPost, bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return nil, "internal_error"
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if outer != nil {
		req.RemoteAddr = outer.RemoteAddr
		if ua := outer.Header.Get("User-Agent"); ua != "" {
			req.Header.Set("User-Agent", ua)
		}
	}
	w := &bufferWriter{header: http.Header{}, status: http.StatusOK}
	root.h.ServeHTTP(w, req)
	raw := bytes.TrimSpace(w.body.Bytes())
	if w.status/100 != 2 {
		var pr Problem
		if json.Unmarshal(raw, &pr) == nil && pr.Code != "" {
			return nil, pr.Code
		}
		return nil, "internal_error"
	}
	if !json.Valid(raw) {
		return nil, "invalid_answer"
	}
	return raw, ""
}

// liveOpList is the comma-separated IDs of ops for the operation descriptions (and so the MCP tools), so a new live
// operation is listed without a second edit.
func liveOpList(ops []fleet.LiveOp) string {
	ids := make([]string, len(ops))
	for i, op := range ops {
		ids[i] = op.ID
	}
	return strings.Join(ids, ", ")
}

// cachedOpList is the comma-separated IDs of the cached list operations.
func cachedOpList() string {
	ids := make([]string, len(fleet.CachedOps))
	for i, op := range fleet.CachedOps {
		ids[i] = op.ID
	}
	return strings.Join(ids, ", ")
}

func unknownFleetOp() error {
	return Err(http.StatusNotFound, "not_found", "There is no fleet operation with this name.",
		"Use one of the operations listed in the API docs of get-fleet-list and get-fleet-live.")
}

func registerFleetLists(h huma.API, d Deps, root *rootHandler) {
	Register(h, huma.Operation{
		OperationID: "list-fleet-instances", Method: http.MethodGet, Path: "/api/v1/fleet/instances",
		Summary: "List the instances for the instance selector", Tags: []string{"fleet"},
		Description: "The fleet role, this instance and, on a controller, every instance with its state, version and the address of its own UI. " +
			"A caller without scopes on all resources gets no instances.",
	}, OpMeta{}, func(ctx context.Context, _ *struct{}) (*fleetInstancesOutput, error) {
		p, err := fleetCaller(ctx)
		if err != nil {
			return nil, err
		}
		out := &fleetInstancesOutput{}
		out.Body.Role, out.Body.Local = fleet.RoleOff, fleetLocalBody{ID: localInstance, Name: localName(ctx, d)}
		out.Body.Instances = []fleetSelectorInstance{}
		if d.Fleet == nil {
			return out, nil
		}
		if out.Body.Role, err = d.Fleet.Role(ctx); err != nil {
			return nil, fleetError(ctx, d, err)
		}
		if out.Body.Role != fleet.RoleController || len(authz.GlobalScopes(p)) == 0 {
			return out, nil
		}
		for _, i := range d.Fleet.Instances() {
			out.Body.Instances = append(out.Body.Instances, fleetSelectorInstance{
				ID: i.ID, Name: i.Name, State: i.State, Version: i.Version, Compatible: i.Compatible,
				Since: timePtr(i.Since), LastSeenAt: timePtr(i.LastSeenAt), UIURL: i.UIURL, Health: i.Health,
				Addresses: fleetAddrs(i.Addrs),
			})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-fleet-list", Method: http.MethodGet, Path: "/api/v1/fleet/lists/{operation}",
		Summary: "Get a list of every instance", Tags: []string{"fleet"},
		Description: "The answer of a cached list operation (" + cachedOpList() + ") " +
			"of this instance (local, called now with the caller's rights) and, on a controller, of the other instances from the cache " +
			"(never waits on an instance; state and fetched_at tell its age). Remote entries need the operation's read scope on all resources.",
	}, OpMeta{}, func(ctx context.Context, in *fleetListInput) (*fleetEntriesOutput, error) {
		p, err := fleetCaller(ctx)
		if err != nil {
			return nil, err
		}
		op, ok := fleet.CachedOpByID(in.Operation)
		if !ok {
			return nil, unknownFleetOp()
		}
		remote, err := fleetRemote(ctx, d, p)
		if err != nil {
			return nil, err
		}
		sel := in.Instance
		if sel == "" {
			sel = "all"
		}
		out := &fleetEntriesOutput{}
		out.Body.Instances = []fleetEntryBody{}
		if sel == "all" || sel == localInstance {
			target := op.Path
			if op.Query != "" {
				target += "?" + op.Query
			}
			now := d.Now()
			body, code := localCall(ctx, root, in.r, p, target)
			out.Body.Instances = append(out.Body.Instances, fleetEntryBody{ID: localInstance, Name: localName(ctx, d),
				State: fleet.ListOnline, FetchedAt: &now, Error: code, Body: fleetJSON(body)})
		}
		if remote && sel != localInstance {
			for _, e := range d.Fleet.ListEntries(op, sel, authz.GlobalScopes(p)) {
				out.Body.Instances = append(out.Body.Instances, fleetEntryBody{ID: e.ID, Name: e.Name, State: e.State,
					FetchedAt: timePtr(e.FetchedAt), Error: e.Error, Body: fleetJSON(e.Body)})
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-fleet-live", Method: http.MethodGet, Path: "/api/v1/fleet/live/{operation}",
		Summary: "Ask every instance now", Tags: []string{"fleet"},
		Description: "Runs a live read operation (" + liveOpList(fleet.LiveOps) + ") on this instance and, on a controller, on every selected online instance in parallel " +
			"(errors instance_offline, instance_timeout, response_too_large). The controller keeps the instances' answers in its live cache " +
			"(per instance, operation, query and the caller's rights): a fresh answer (15 s, slow-changing operations up to 10 min) is served without asking the instance, " +
			"else the call waits at most 1.5 s: an instance that has not answered by then gets its last answer with stale true and as_of, or state pending " +
			"without one (its fetch goes on, 5 s per instance, analytics 15 s; ask again in about 2 s). An offline instance gets its last answer with stale true. " +
			"Writes through the controller and change notices of the instance end the fresh time early. On a controller the local entry goes through the same cache " +
			"and budget (keyed by the caller's whole principal; writes and changes on the controller end its fresh time). Every query parameter " +
			"except instance, cursors and dimension (and ip for get-threat-address, its {ip} path parameter) is passed to the operation. Remote instances run it with the caller's scopes on all resources. " +
			"An instance of another npme version is not asked when the query has filter conditions (filter) or a traffic class (traffic): its entry has error instance_outdated.",
	}, OpMeta{}, func(ctx context.Context, in *fleetLiveInput) (*fleetEntriesOutput, error) {
		p, err := fleetCaller(ctx)
		if err != nil {
			return nil, err
		}
		op, ok := fleet.LiveOpByID(in.Operation)
		if !ok {
			return nil, unknownFleetOp()
		}
		var cursors map[string]string
		if in.Cursors != "" {
			if err := json.Unmarshal([]byte(in.Cursors), &cursors); err != nil || cursors == nil {
				return nil, Err(http.StatusUnprocessableEntity, "invalid_input", "cursors must be a JSON object of strings.",
					`Send cursors like {"local":"<cursor>","<instance id>":"<cursor>"}.`)
			}
		}
		path := op.Path
		query := in.query
		if strings.Contains(path, "{ip}") {
			// the {ip} path parameter of get-threat-address comes as the query parameter ip
			ip := query.Get("ip")
			if ip == "" {
				return nil, Err(http.StatusUnprocessableEntity, "invalid_input", "ip is required for "+op.ID+".",
					"Add the query parameter ip, for example ip=203.0.113.9.")
			}
			query = url.Values{}
			for k, v := range in.query {
				if k != "ip" {
					query[k] = v
				}
			}
			path = strings.ReplaceAll(path, "{ip}", url.PathEscape(ip))
		}
		if strings.Contains(path, "{dimension}") {
			if in.Dimension == "" {
				return nil, Err(http.StatusUnprocessableEntity, "invalid_input", "dimension is required for "+op.ID+".",
					"Add the query parameter dimension, for example dimension=path.")
			}
			path = strings.ReplaceAll(path, "{dimension}", url.PathEscape(in.Dimension))
		}
		remote, err := fleetRemote(ctx, d, p)
		if err != nil {
			return nil, err
		}
		sel := in.Instance
		if sel == "" {
			sel = "all"
		}
		_, localPage := cursors[localInstance]
		out := &fleetEntriesOutput{}
		out.Body.Instances = []fleetEntryBody{}
		var local *fleetEntryBody
		var wg sync.WaitGroup
		if (sel == "all" || sel == localInstance) && (cursors == nil || localPage) {
			q := url.Values{}
			for k, v := range query {
				q[k] = v
			}
			if c := cursors[localInstance]; c != "" {
				q.Set("cursor", c)
			}
			target := path
			if len(q) > 0 {
				target += "?" + q.Encode()
			}
			local = &fleetEntryBody{}
			wg.Add(1)
			go func() { // in parallel with the instances: the answer waits for the slowest, never for the sum
				defer wg.Done()
				*local = localLive(ctx, d, root, in.r, p, op, target, nil, remote)
			}()
		}
		var entries []fleet.LiveEntry
		if remote && sel != localInstance {
			entries = d.Fleet.Live(ctx, op, sel, path, query, cursors,
				fleet.Caller{Actor: p.Label, Scopes: authz.GlobalScopes(p)})
		}
		wg.Wait()
		if local != nil {
			out.Body.Instances = append(out.Body.Instances, *local)
		}
		for _, e := range entries {
			out.Body.Instances = append(out.Body.Instances, liveEntryBody(e))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "post-fleet-live", Method: http.MethodPost, Path: "/api/v1/fleet/live/{operation}",
		Summary: "Ask every instance now (with a body)", Tags: []string{"fleet"},
		Description: "Runs a live read operation that takes a JSON body (" + liveOpList(fleet.LivePostOps) + ") on this instance and, on a controller, on every selected " +
			"online instance of the same npme version in parallel, through the live cache like get-fleet-live (the body is part of the cache key). The body (at most 64 KiB) goes to every instance as it is. " +
			"An instance of another version is not asked: its entry has error instance_outdated. Remote instances run it with the caller's " +
			"scopes on all resources; every instance checks them itself. The answer is the same as get-fleet-live. dry_run=true checks the operation and the body and asks no instance.",
	}, OpMeta{}, func(ctx context.Context, in *fleetLivePostInput) (*fleetEntriesOutput, error) {
		p, err := fleetCaller(ctx)
		if err != nil {
			return nil, err
		}
		op, ok := fleet.LivePostOpByID(in.Operation)
		if !ok {
			return nil, unknownFleetOp()
		}
		if len(in.Body) > fleet.MaxLiveBody {
			return nil, Err(http.StatusRequestEntityTooLarge, "body_too_large", "The body is larger than 64 KiB.", "Send a smaller body.")
		}
		body := []byte(in.Body)
		if len(bytes.TrimSpace(body)) == 0 || !json.Valid(body) {
			return nil, Err(http.StatusUnprocessableEntity, "invalid_input", "The body must be JSON.", "Send the operation's JSON body.")
		}
		if in.DryRun {
			out := &fleetEntriesOutput{}
			out.Body.Instances = []fleetEntryBody{}
			return out, nil
		}
		remote, err := fleetRemote(ctx, d, p)
		if err != nil {
			return nil, err
		}
		sel := in.Instance
		if sel == "" {
			sel = "all"
		}
		out := &fleetEntriesOutput{}
		out.Body.Instances = []fleetEntryBody{}
		var local *fleetEntryBody
		var wg sync.WaitGroup
		if sel == "all" || sel == localInstance {
			local = &fleetEntryBody{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				*local = localLive(ctx, d, root, in.r, p, op, op.Path, body, remote)
			}()
		}
		var entries []fleet.LiveEntry
		if remote && sel != localInstance {
			entries = d.Fleet.LivePost(ctx, op, sel, op.Path, body, fleet.Caller{Actor: p.Label, Scopes: authz.GlobalScopes(p)})
		}
		wg.Wait()
		if local != nil {
			out.Body.Instances = append(out.Body.Instances, *local)
		}
		for _, e := range entries {
			out.Body.Instances = append(out.Body.Instances, liveEntryBody(e))
		}
		return out, nil
	})
}

// localLive is this instance's entry of a live operation (body nil = GET). On a controller whose caller sees the
// instances (remote) it goes through the live cache like an instance (fleet.Service.LiveLocal: fresh answer, else at
// most the live budget, then stale or pending while the call goes on), keyed by the caller's whole principal and the
// request facts that change the answer, so a slow local query never holds up the other instances' entries. Else
// it runs now.
func localLive(ctx context.Context, d Deps, root *rootHandler, outer *http.Request, p authz.Principal, op fleet.LiveOp,
	target string, body []byte, remote bool) fleetEntryBody {
	name := localName(ctx, d)
	if !remote {
		b, code := localCallBody(ctx, root, outer, p, target, body)
		return fleetEntryBody{ID: localInstance, Name: name, State: fleet.ListOnline, Error: code, Body: fleetJSON(b)}
	}
	// the call may outlive the request (it fills the cache): it keeps only what it needs of the request
	base := BaseURL(ctx)
	rp, admin := adminRequestFrom(ctx)
	call := &http.Request{Header: http.Header{}}
	if outer != nil {
		call.RemoteAddr = outer.RemoteAddr
		if ua := outer.Header.Get("User-Agent"); ua != "" {
			call.Header.Set("User-Agent", ua)
		}
	}
	rights := fleet.LocalRights(p, base, rp.ID, rp.Origin)
	// a token or OAuth principal may be revoked after the request: its answers are never refreshed in the background
	refresh := p.Kind == authz.PrincipalSession
	e := d.Fleet.LiveLocal(ctx, op, target, body, rights, refresh, func(fctx context.Context) (json.RawMessage, string) {
		fctx = WithBaseURL(fctx, base)
		if admin {
			fctx = WithAdminRequest(fctx, rp.ID, rp.Origin)
		}
		return localCallBody(fctx, root, call, p, target, body)
	})
	b := liveEntryBody(e)
	b.ID, b.Name = localInstance, name
	return b
}

// liveEntryBody is the answer entry of a live entry of an instance.
func liveEntryBody(e fleet.LiveEntry) fleetEntryBody {
	b := fleetEntryBody{ID: e.ID, Name: e.Name, State: e.State, Error: e.Error, Body: fleetJSON(e.Body), Stale: e.Stale}
	if !e.AsOf.IsZero() {
		b.AsOf = e.AsOf.UnixMilli()
	}
	return b
}

type fleetLivePostInput struct {
	r         *http.Request
	Operation string          `path:"operation" maxLength:"64" doc:"A live operation with a body: check-ip-blocks"`
	Instance  string          `query:"instance" maxLength:"100" doc:"all (default), local or an instance ID"`
	DryRun    bool            `query:"dry_run" doc:"Check the operation and the body without asking any instance (instances stays empty)"`
	Body      json.RawMessage `doc:"The JSON body of the operation, sent to every instance as it is (at most 64 KiB)"`
}

// Resolve keeps the request: the local entry is an in-process call with its address.
func (in *fleetLivePostInput) Resolve(ctx huma.Context) []error {
	in.r, _ = humago.Unwrap(ctx)
	return nil
}
