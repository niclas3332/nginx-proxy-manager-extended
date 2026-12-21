package fleet

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

const (
	liveTimeout          = 5 * time.Second
	liveAnalyticsTimeout = 15 * time.Second
	liveMaxBody          = 8 << 20
)

// LiveOp is a read operation the controller asks every selected instance at request time (no cache): Path is the
// instance path (with {dimension} for get-analytics-top and get-analytics-values), Timeout the wait per instance.
type LiveOp struct {
	ID, Path string
	Timeout  time.Duration
}

// LiveOps are the operations get-fleet-live fans out (spec §7.3).
var LiveOps = []LiveOp{
	{"get-analytics-summary", "/api/v1/analytics/summary", liveAnalyticsTimeout},
	{"get-analytics-timeseries", "/api/v1/analytics/timeseries", liveAnalyticsTimeout},
	{"get-analytics-top", "/api/v1/analytics/top/{dimension}", liveAnalyticsTimeout},
	{"get-analytics-values", "/api/v1/analytics/values/{dimension}", liveAnalyticsTimeout},
	{"get-analytics-split", "/api/v1/analytics/split", liveAnalyticsTimeout},
	{"list-analytics-requests", "/api/v1/analytics/requests", liveAnalyticsTimeout},
	{"list-audit", "/api/v1/audit", liveTimeout},
	{"list-errors", "/api/v1/errors", liveTimeout},
	{"list-error-groups", "/api/v1/errors/groups", liveTimeout},
	{"get-error-timeseries", "/api/v1/errors/timeseries", liveAnalyticsTimeout},
	{"list-notification-events", "/api/v1/notifications/events", liveTimeout},
	{"list-security-findings", "/api/v1/security/findings", liveTimeout},
	{"list-uptime-incidents", "/api/v1/uptime/incidents", liveTimeout},
	{"get-uptime-overview", "/api/v1/uptime/overview", liveTimeout},
	{"get-scanner-status", "/api/v1/scanner/status", liveTimeout},
	{"get-scanner-rules", "/api/v1/scanner/rules", liveTimeout},
	{"list-scanner-blocks", "/api/v1/scanner/blocks", liveTimeout},
	{"check-ip-block", "/api/v1/scanner/check", liveTimeout},
	{"list-crowdsec-decisions", "/api/v1/crowdsec/decisions", liveTimeout},
	{"get-crowdsec-status", "/api/v1/crowdsec/status", liveTimeout},
	{"get-crowdsec-analytics", "/api/v1/crowdsec/analytics", liveAnalyticsTimeout},
	{"list-crowdsec-history", "/api/v1/crowdsec/history", liveAnalyticsTimeout},
	{"list-scanner-allow-list", "/api/v1/scanner/allow-list", liveTimeout},
	{"list-tokens", "/api/v1/tokens", liveTimeout},
	{"list-builds", "/api/v1/builds", liveTimeout},
	{"list-error-incidents", "/api/v1/errors/incidents", liveTimeout},
	{"list-broken-endpoints", "/api/v1/errors/broken", liveTimeout},
	{"get-apps-system", "/api/v1/system/apps", liveTimeout},
	{"list-runtimes", "/api/v1/runtimes", liveTimeout},
	{"get-sites-settings", "/api/v1/settings/sites", liveTimeout},
	{"get-uptime-settings", "/api/v1/settings/uptime", liveTimeout},
	{"list-backups", "/api/v1/backups", liveTimeout},
	{"list-proxy-profile-suggestions", "/api/v1/proxy-profiles/suggestions", liveTimeout},
	{"list-domain-expiry", "/api/v1/domains/expiry", liveTimeout},
	{"get-system-status", "/api/v1/system/status", liveTimeout},
	{"get-system-history", "/api/v1/system/history", liveAnalyticsTimeout},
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
// problem code of the instance's error answer.
type LiveEntry struct {
	ID, Name, State, Error string
	Body                   json.RawMessage
}

// Live asks the selected instances (sel "all" or "" = every instance, else one ID) for op in parallel and returns
// their answers ordered by priority. path is op.Path with its parameters filled, query the operation's query. With
// cursors non-nil only the instances with a key in cursors are asked (paging: an instance without a key is done),
// each with its own cursor. Every instance gets at most op.Timeout; an offline instance is not asked. The request
// runs on the instance as the caller (Forward: its fleet token cut down to caller.Scopes); a caller without scopes
// on all resources gets no entries.
func (s *Service) Live(ctx context.Context, op LiveOp, sel string, path string, query url.Values, cursors map[string]string, caller Caller) []LiveEntry {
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
	var wg sync.WaitGroup
	for i := range out {
		e := &out[i]
		_, compatible, connected, ok := c.Lookup(e.ID)
		if !ok || !connected {
			e.State, e.Error = ListOffline, "instance_offline"
			continue
		}
		e.State = ListOnline
		if !compatible {
			e.State = ListVersionMismatch // reads still work
			if len(query["filter"]) > 0 || query.Get("traffic") != "" {
				// another version may not know filter conditions or traffic classes and would answer without them
				e.Error = "instance_outdated"
				continue
			}
		}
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
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.Body, e.Error = s.liveOne(ctx, op.Timeout, e.ID, target, caller)
			if e.Error == "instance_offline" {
				e.State = ListOffline
			}
		}()
	}
	wg.Wait()
	return out
}

// liveOne runs one live GET on the instance and returns its JSON answer or the error code.
func (s *Service) liveOne(ctx context.Context, timeout time.Duration, id, target string, caller Caller) (json.RawMessage, string) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, "invalid_input"
	}
	resp, err := s.Forward(ctx, id, caller, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "instance_timeout"
		}
		return nil, "instance_offline"
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, liveMaxBody+1))
	switch {
	case err != nil && ctx.Err() != nil:
		return nil, "instance_timeout"
	case err != nil:
		return nil, "instance_offline"
	case resp.StatusCode/100 != 2:
		return nil, liveProblemCode(resp.StatusCode, body)
	case len(body) > liveMaxBody:
		return nil, "response_too_large"
	case !json.Valid(body):
		return nil, "invalid_answer"
	}
	return body, ""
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
