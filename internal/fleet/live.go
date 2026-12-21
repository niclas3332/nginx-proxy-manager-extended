package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	liveTimeout          = 5 * time.Second
	liveAnalyticsTimeout = 15 * time.Second
	liveMaxBody          = 8 << 20
)

// LiveOp is a read operation the controller asks every selected instance at request time, through the live cache
// (livecache.go): Path is the instance path (with {dimension} for get-analytics-top and get-analytics-values, {ip} for
// get-threat-address), Timeout the longest fetch per instance (the request itself waits at most the live budget).
// Method is "" (GET, get-fleet-live) or POST (a read that takes a JSON body, post-fleet-live). TTL is how long an
// answer stays fresh in the cache (0 = 15 s); a fresh answer is served without asking the instance. SaltTTL (> 0) is
// the fresh time of a request with a salt parameter (keyed address hashes, up to about 1.5 MB per instance): such an
// answer is never refreshed in the background, so a page that asks again within SaltTTL with the same salt gets the
// cached answer and the instances are asked at most once per SaltTTL.
type LiveOp struct {
	ID, Path string
	Timeout  time.Duration
	Method   string
	TTL      time.Duration
	SaltTTL  time.Duration
}

// MaxLiveBody is the largest JSON body post-fleet-live forwards.
const MaxLiveBody = 64 << 10

// LiveOps are the operations get-fleet-live fans out (spec §7.3).
var LiveOps = []LiveOp{
	{ID: "get-analytics-summary", Path: "/api/v1/analytics/summary", Timeout: liveAnalyticsTimeout},
	{ID: "get-analytics-timeseries", Path: "/api/v1/analytics/timeseries", Timeout: liveAnalyticsTimeout},
	{ID: "get-analytics-top", Path: "/api/v1/analytics/top/{dimension}", Timeout: liveAnalyticsTimeout},
	{ID: "get-analytics-values", Path: "/api/v1/analytics/values/{dimension}", Timeout: liveAnalyticsTimeout},
	{ID: "get-analytics-split", Path: "/api/v1/analytics/split", Timeout: liveAnalyticsTimeout},
	{ID: "list-analytics-requests", Path: "/api/v1/analytics/requests", Timeout: liveAnalyticsTimeout},
	{ID: "list-audit", Path: "/api/v1/audit", Timeout: liveTimeout},
	{ID: "list-errors", Path: "/api/v1/errors", Timeout: liveTimeout},
	{ID: "list-error-groups", Path: "/api/v1/errors/groups", Timeout: liveTimeout},
	{ID: "get-error-timeseries", Path: "/api/v1/errors/timeseries", Timeout: liveAnalyticsTimeout},
	{ID: "list-notification-events", Path: "/api/v1/notifications/events", Timeout: liveTimeout},
	{ID: "list-security-findings", Path: "/api/v1/security/findings", Timeout: liveTimeout},
	{ID: "list-uptime-incidents", Path: "/api/v1/uptime/incidents", Timeout: liveTimeout},
	{ID: "get-uptime-overview", Path: "/api/v1/uptime/overview", Timeout: liveTimeout},
	{ID: "get-scanner-status", Path: "/api/v1/scanner/status", Timeout: liveTimeout},
	{ID: "get-scanner-rules", Path: "/api/v1/scanner/rules", Timeout: liveTimeout},
	{ID: "list-scanner-blocks", Path: "/api/v1/scanner/blocks", Timeout: liveTimeout},
	{ID: "check-ip-block", Path: "/api/v1/scanner/check", Timeout: liveTimeout},
	{ID: "list-crowdsec-decisions", Path: "/api/v1/crowdsec/decisions", Timeout: liveTimeout},
	{ID: "get-crowdsec-status", Path: "/api/v1/crowdsec/status", Timeout: liveTimeout},
	{ID: "get-crowdsec-analytics", Path: "/api/v1/crowdsec/analytics", Timeout: liveAnalyticsTimeout},
	{ID: "list-crowdsec-history", Path: "/api/v1/crowdsec/history", Timeout: liveAnalyticsTimeout},
	{ID: "list-scanner-allow-list", Path: "/api/v1/scanner/allow-list", Timeout: liveTimeout},
	{ID: "list-tokens", Path: "/api/v1/tokens", Timeout: liveTimeout},
	{ID: "list-builds", Path: "/api/v1/builds", Timeout: liveTimeout},
	{ID: "list-error-incidents", Path: "/api/v1/errors/incidents", Timeout: liveTimeout},
	{ID: "list-broken-endpoints", Path: "/api/v1/errors/broken", Timeout: liveTimeout},
	{ID: "get-apps-system", Path: "/api/v1/system/apps", Timeout: liveTimeout},
	{ID: "list-runtimes", Path: "/api/v1/runtimes", Timeout: liveTimeout},
	{ID: "get-sites-settings", Path: "/api/v1/settings/sites", Timeout: liveTimeout},
	{ID: "get-uptime-settings", Path: "/api/v1/settings/uptime", Timeout: liveTimeout},
	{ID: "list-backups", Path: "/api/v1/backups", Timeout: liveTimeout},
	{ID: "get-backup-settings", Path: "/api/v1/settings/backups", Timeout: liveTimeout},
	{ID: "list-orphaned-apps", Path: "/api/v1/backups/orphaned-apps", Timeout: liveTimeout},
	{ID: "get-notification-settings", Path: "/api/v1/settings/notifications", Timeout: liveTimeout},
	{ID: "list-proxy-profile-suggestions", Path: "/api/v1/proxy-profiles/suggestions", Timeout: liveTimeout},
	{ID: "list-domain-expiry", Path: "/api/v1/domains/expiry", Timeout: liveTimeout},
	{ID: "get-system-status", Path: "/api/v1/system/status", Timeout: liveTimeout},
	{ID: "get-system-history", Path: "/api/v1/system/history", Timeout: liveAnalyticsTimeout},
	{ID: "get-threats", Path: "/api/v1/threats", Timeout: liveAnalyticsTimeout, SaltTTL: 5 * time.Minute},
	{ID: "list-threat-addresses", Path: "/api/v1/threats/addresses", Timeout: liveAnalyticsTimeout},
	{ID: "get-threat-address", Path: "/api/v1/threats/addresses/{ip}", Timeout: liveAnalyticsTimeout},
	{ID: "get-honeypot-stats", Path: "/api/v1/honeypots/stats", Timeout: liveAnalyticsTimeout, TTL: time.Minute},
	{ID: "nginx-status", Path: "/api/v1/nginx/status", Timeout: liveTimeout},
	{ID: "list-analytics-segments", Path: "/api/v1/analytics/segments", Timeout: liveTimeout},
	// The settings of every instance (Settings under All); these GETs never return a secret, only whether one is set.
	{ID: "get-admin-port-settings", Path: "/api/v1/settings/admin-port", Timeout: liveTimeout},
	{ID: "get-analytics-settings", Path: "/api/v1/settings/analytics", Timeout: liveTimeout},
	{ID: "get-apps-settings", Path: "/api/v1/settings/apps", Timeout: liveTimeout},
	{ID: "get-build-settings", Path: "/api/v1/settings/builds", Timeout: liveTimeout},
	{ID: "get-crowdsec-settings", Path: "/api/v1/settings/crowdsec", Timeout: liveTimeout},
	{ID: "get-domain-expiry-settings", Path: "/api/v1/settings/domains", Timeout: liveTimeout},
	{ID: "get-error-settings", Path: "/api/v1/settings/errors", Timeout: liveTimeout},
	{ID: "get-oauth-settings", Path: "/api/v1/settings/oauth", Timeout: liveTimeout},
	{ID: "get-oidc-settings", Path: "/api/v1/settings/oidc", Timeout: liveTimeout},
	{ID: "get-scanner-settings", Path: "/api/v1/settings/scanner", Timeout: liveTimeout},
	{ID: "get-block-responses", Path: "/api/v1/settings/responses", Timeout: liveTimeout},
	{ID: "get-security-settings", Path: "/api/v1/settings/security", Timeout: liveTimeout},
	{ID: "get-lan-address-settings", Path: "/api/v1/settings/lan-addresses", Timeout: liveTimeout},
	{ID: "list-oauth-clients", Path: "/api/v1/oauth/clients", Timeout: liveTimeout},
	// DNS management: the instance asks the DNS provider (Cloudflare API), so the longer timeout.
	{ID: "list-dns-zones", Path: "/api/v1/dns/zones", Timeout: liveAnalyticsTimeout, TTL: time.Minute},
	{ID: "list-dns-records", Path: "/api/v1/dns/records", Timeout: liveAnalyticsTimeout, TTL: 30 * time.Second},
}

// LivePostOps are the read operations with a JSON body that post-fleet-live fans out (Method POST).
var LivePostOps = []LiveOp{
	{ID: "check-ip-blocks", Path: "/api/v1/scanner/check", Timeout: liveTimeout, Method: http.MethodPost},
}

// LivePostOpByID returns the POST live operation with this ID.
func LivePostOpByID(id string) (LiveOp, bool) {
	for _, op := range LivePostOps {
		if op.ID == id {
			return op, true
		}
	}
	return LiveOp{}, false
}

// LiveOpByID returns the live operation with this ID.
func LiveOpByID(id string) (LiveOp, bool) {
	for _, op := range LiveOps {
		if op.ID == id {
			return op, true
		}
	}
	return LiveOp{}, false
}

// LiveEntry is the answer of one instance to a live operation. Body is the instance's JSON answer (checked to be
// valid JSON, at most 8 MiB); Error is instance_offline, instance_timeout, response_too_large, invalid_answer,
// instance_outdated (another version and the query has filter conditions or a traffic class: not asked) or the
// problem code of the instance's error answer. The answers come through the live cache: Stale marks a Body that is
// older than the operation's fresh time (the instance did not answer within the budget, its fetch failed or it is
// offline), AsOf is when the instance gave Body (zero without one). State pending: the instance has not answered
// within the budget and nothing is cached; its fetch goes on and the next call gets the answer.
type LiveEntry struct {
	ID, Name, State, Error string
	Body                   json.RawMessage
	Stale                  bool
	AsOf                   time.Time
}

type noBudgetKey struct{}

// WithoutLiveBudget makes the live calls with ctx wait for every instance up to its operation's timeout instead of
// the live budget (server-side evaluations such as saved filter alerts, which need the instances' answers, not a fast
// page). Fresh cached answers are still used.
func WithoutLiveBudget(ctx context.Context) context.Context {
	return context.WithValue(ctx, noBudgetKey{}, true)
}

// Live asks the selected instances (sel "all" or "" = every instance, else one ID) for op in parallel and returns
// their answers ordered by priority. path is op.Path with its parameters filled, query the operation's query. With
// cursors non-nil only the instances with a key in cursors are asked (paging: an instance without a key is done),
// each with its own cursor. The answers come through the live cache: a fresh answer is served at once, else the
// instance is asked and the call waits at most the live budget (default 1.5 s, see WithoutLiveBudget); an instance
// that has not answered by then gets its last answer (Stale) or state pending, and its fetch goes on up to
// op.Timeout. An offline instance is not asked; it gets its last answer (Stale) when one is cached. The request runs
// on the instance as the caller (Forward: its fleet token cut down to caller.Scopes); a caller without scopes on all
// resources gets no entries.
func (s *Service) Live(ctx context.Context, op LiveOp, sel string, path string, query url.Values, cursors map[string]string, caller Caller) []LiveEntry {
	return s.live(ctx, op, sel, path, query, cursors, nil, caller)
}

// LivePost is Live for a POST operation (op.Method POST): body (JSON, at most MaxLiveBody) goes to every selected
// online instance of this version; an instance of another version is not asked (error instance_outdated), because
// it may not know the operation's body.
func (s *Service) LivePost(ctx context.Context, op LiveOp, sel string, path string, body []byte, caller Caller) []LiveEntry {
	if body == nil {
		body = []byte{}
	}
	return s.live(ctx, op, sel, path, nil, nil, body, caller)
}

func (s *Service) live(ctx context.Context, op LiveOp, sel string, path string, query url.Values, cursors map[string]string, body []byte, caller Caller) []LiveEntry {
	c := s.o.Controller
	if c == nil || len(caller.Scopes) == 0 {
		return nil
	}
	var out []LiveEntry
	for _, st := range c.Status() {
		if sel != "" && sel != "all" && sel != st.ID {
			continue
		}
		if cursors != nil {
			if _, ok := cursors[st.ID]; !ok {
				continue
			}
		}
		out = append(out, LiveEntry{ID: st.ID, Name: st.Name})
	}
	deadline := s.liveDeadline(ctx)
	var wg sync.WaitGroup
	for i := range out {
		e := &out[i]
		q := url.Values{}
		for k, v := range query {
			q[k] = append([]string(nil), v...)
		}
		if cur := cursors[e.ID]; cur != "" {
			q.Set("cursor", cur)
		}
		target := "http://fleet" + path
		if len(q) > 0 {
			target += "?" + q.Encode()
		}
		st, compatible, connected, ok := c.Lookup(e.ID)
		preset := presetOf(st)
		// strict: an instance that reports no preset (older version) may cut the controller's rights unseen
		req := liveReq{inst: e.ID, op: op, target: target, body: body, caller: caller, strict: preset == "",
			unbounded: deadline.IsZero()}
		rights := rightsFingerprint(caller.Scopes, preset)
		if !ok || !connected {
			e.State, e.Error = ListOffline, "instance_offline"
			if res, have := s.lc.cached(req, rights); have {
				e.Body, e.Stale, e.AsOf = res.body, true, res.asOf
				s.lc.count(CacheStale)
			} else {
				s.lc.count(CacheMiss)
			}
			continue
		}
		e.State = ListOnline
		if !compatible {
			e.State = ListVersionMismatch // reads still work
			if body != nil || len(query["filter"]) > 0 || query.Get("traffic") != "" {
				// another version may not know filter conditions, traffic classes or the body of a POST operation
				e.Error = "instance_outdated"
				continue
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := s.lc.get(ctx, deadline, req, rights)
			e.Body, e.Error, e.Stale, e.AsOf = res.body, res.err, res.stale, res.asOf
			switch {
			case res.pending:
				e.State = ListPending
			case e.Error == "instance_offline":
				e.State = ListOffline
			}
		}()
	}
	wg.Wait()
	return out
}

// liveDeadline is the end of the live budget of a call with ctx; zero with WithoutLiveBudget.
func (s *Service) liveDeadline(ctx context.Context) time.Time {
	if noBudget, _ := ctx.Value(noBudgetKey{}).(bool); noBudget {
		return time.Time{}
	}
	return time.Now().Add(s.o.LiveBudget)
}

// LocalLiveID is the instance key of the controller's own answers in the live cache (instance IDs are UUIDs).
const LocalLiveID = "local"

// LiveLocal answers the controller's own entry of a live operation through the live cache, like an instance: a
// fresh answer at once, else fetch runs (one per key at a time, at most op.Timeout, on a context of the cache, never
// of the request) and the call waits at most the live budget (WithoutLiveBudget: until it ends); after that the
// entry gets the last answer (Stale) or state pending and the fetch goes on and fills the cache. target is the
// request path with its encoded query, body the JSON body of a POST operation (nil = GET), rights the caller's
// fingerprint (LocalRights). refresh false = the entry is never refreshed in the background (a token or OAuth
// principal, which may be revoked meanwhile). fetch must not use the request's context. Without the live cache (no
// controller side) fetch runs at once with ctx. The entry has ID LocalLiveID and no name.
func (s *Service) LiveLocal(ctx context.Context, op LiveOp, target string, body []byte, rights string, refresh bool,
	fetch func(ctx context.Context) (json.RawMessage, string)) LiveEntry {
	e := LiveEntry{ID: LocalLiveID, State: ListOnline}
	if s == nil || s.lc == nil {
		e.Body, e.Error = fetch(ctx)
		return e
	}
	run := func(ctx context.Context) (json.RawMessage, string) {
		ctx, cancel := context.WithTimeout(ctx, op.Timeout)
		defer cancel()
		return fetch(ctx)
	}
	deadline := s.liveDeadline(ctx)
	req := liveReq{inst: LocalLiveID, op: op, target: target, body: body, fetch: run, noRefresh: !refresh,
		unbounded: deadline.IsZero()}
	res := s.lc.get(ctx, deadline, req, rights)
	e.Body, e.Error, e.Stale, e.AsOf = res.body, res.err, res.stale, res.asOf
	if res.pending {
		e.State = ListPending
	}
	return e
}

// LocalWrites marks the controller's own live answers old after a successful write through the REST API (not dry
// runs, not the read operations with a body and not the fleet live calls), so the next live call runs them again.
func (s *Service) LocalWrites(next http.Handler) http.Handler {
	if s == nil || s.lc == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if dry, _ := strconv.ParseBool(r.URL.Query().Get("dry_run")); dry || liveReadPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status >= 200 && sw.status < 300 {
			s.lc.invalidate(LocalLiveID)
		}
	})
}

// liveReadPath reports whether a POST on path only reads: the fleet live calls and the live operations with a body.
func liveReadPath(path string) bool {
	if strings.HasPrefix(path, "/api/v1/fleet/live/") {
		return true
	}
	for _, op := range LivePostOps {
		if op.Path == path {
			return true
		}
	}
	return false
}

// presetOf is the rights preset the instance gives this controller (from its health report; "" when unknown).
func presetOf(st InstanceStatus) string {
	if st.Health == nil {
		return ""
	}
	return st.Health.Preset
}

// liveOne runs one live GET (body nil) or POST with body on the instance and returns its JSON answer or the error
// code.
func (s *Service) liveOne(ctx context.Context, timeout time.Duration, id, target string, body []byte, caller Caller) (json.RawMessage, string) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	method, rd := http.MethodGet, io.Reader(nil)
	if body != nil {
		method, rd = http.MethodPost, bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return nil, "invalid_input"
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.Forward(ctx, id, caller, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "instance_timeout"
		}
		return nil, "instance_offline"
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, liveMaxBody+1))
	switch {
	case err != nil && ctx.Err() != nil:
		return nil, "instance_timeout"
	case err != nil:
		return nil, "instance_offline"
	case resp.StatusCode/100 != 2:
		return nil, liveProblemCode(resp.StatusCode, answer)
	case len(answer) > liveMaxBody:
		return nil, "response_too_large"
	case !json.Valid(answer):
		return nil, "invalid_answer"
	}
	return answer, ""
}

// liveProblemCode is the problem code of an error answer of the instance (only [a-z0-9_], at most 64 characters),
// else http_<status>.
func liveProblemCode(status int, body []byte) string {
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &p)
	if p.Code != "" && len(p.Code) <= 64 && validCode(p.Code) {
		return p.Code
	}
	return "http_" + strconv.Itoa(status)
}
