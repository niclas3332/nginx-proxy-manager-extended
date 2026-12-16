package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// Variables, so tests can shorten them.
var (
	liveHeartbeat = 15 * time.Second // comment line and dropped event
	liveLifetime  = 10 * time.Minute // the stream ends; EventSource reconnects
)

const streamWriteTimeout = 30 * time.Second // write deadline of every write of a stream

type analyticsLiveInput struct {
	AnalyticsFilterParams
}

func registerAnalyticsLive(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "stream-analytics-live", Method: http.MethodGet, Path: "/api/v1/analytics/live",
		Summary: "Stream requests live", Tags: []string{"analytics"},
		Description: "Server-sent events with every request that is stored from now on and matches the filters (from and to are ignored). " +
			"The privacy level applies as for stored rows; hosts at level off, and dropped bot requests, send nothing. Tokens see only the hosts they have analytics:read for. " +
			"The stream starts with \"retry: 5000\". Each request is an event \"request\" whose data is a request object as in the request list (id is 0). " +
			"Every 15 seconds the server sends the comment \": ping\" and, when rows were dropped because the client read too slowly (256 rows buffered), " +
			"an event \"dropped\" with data {\"count\":n}. The stream ends after 10 minutes; EventSource reconnects. " +
			"At most 8 streams run at the same time, at most 3 per user or token (429 too_many_live_streams). " +
			"Every 15 seconds the server checks the credentials again and ends the stream when the session or token is no longer valid.",
		Responses: map[string]*huma.Response{"200": {
			Description: "Event stream",
			Content:     map[string]*huma.MediaType{"text/event-stream": {Schema: &huma.Schema{Type: "string"}}},
		}},
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, in *analyticsLiveInput) (*huma.StreamResponse, error) {
		if d.Analytics == nil || d.Analytics.Live() == nil {
			return nil, analyticsUnavailable()
		}
		params := in.AnalyticsFilterParams
		params.From, params.To = "", ""
		f, err := analyticsFilter(ctx, d, params)
		if err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		sub, err := d.Analytics.Live().Subscribe(string(p.Kind)+":"+p.UserID+":"+p.TokenID, f)
		switch {
		case errors.Is(err, analytics.ErrTooManyStreams):
			return nil, Err(http.StatusTooManyRequests, "too_many_live_streams",
				"Too many live streams are open: at most 8 in total and 3 per user or token.",
				"Close a live view in another tab or wait until a stream ends, then try again.")
		case errors.Is(err, analytics.ErrLiveClosed):
			return nil, Err(http.StatusServiceUnavailable, "analytics_unavailable", "The server is stopping.",
				"Connect again in a few seconds.")
		case err != nil:
			d.Log.Error("subscribe to the live stream", "error", err)
			return nil, internalError()
		}
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			defer sub.Close()
			_, w := humago.Unwrap(hctx)
			streamLive(hctx.Context(), w, sub, liveRecheck(hctx, d))
		}}, nil
	})
}

// liveRecheck returns a check that authenticates the credentials of the
// request again (one lookup) and reports whether they still belong to the
// same caller: a logged-out or expired session and a revoked or expired token
// end the stream.
func liveRecheck(hctx huma.Context, d Deps) func(context.Context) bool {
	authorization, remoteAddr := hctx.Header("Authorization"), hctx.RemoteAddr()
	cookie := ""
	if c, err := huma.ReadCookie(hctx, sessionCookie); err == nil {
		cookie = c.Value
	}
	want, _ := authz.FromContext(hctx.Context())
	return func(ctx context.Context) bool {
		p, _, err := authenticate(ctx, d, authorization, cookie, remoteAddr)
		return err == nil && p.Kind != "" && p.Kind == want.Kind && p.UserID == want.UserID && p.TokenID == want.TokenID
	}
}

// streamLive writes the events of sub until the lifetime ends, ctx ends, sub
// is closed, a write fails or, at a heartbeat, valid reports that the
// credentials are no longer valid. Every write gets its own deadline, so the
// stream outlives the server's WriteTimeout.
func streamLive(ctx context.Context, w http.ResponseWriter, sub *analytics.Subscription, valid func(context.Context) bool) {
	rc := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	write := func(s string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout)) // not supported by every writer (tests)
		if _, err := w.Write([]byte(s)); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !write("retry: 5000\n\n") {
		return
	}
	beat := time.NewTicker(liveHeartbeat)
	defer beat.Stop()
	end := time.NewTimer(liveLifetime)
	defer end.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-end.C:
			return
		case <-beat.C:
			if !valid(ctx) {
				return
			}
			msg := ": ping\n\n"
			if n := sub.TakeDropped(); n > 0 {
				msg += fmt.Sprintf("event: dropped\ndata: {\"count\":%d}\n\n", n)
			}
			if !write(msg) {
				return
			}
		case r, ok := <-sub.C:
			if !ok {
				return
			}
			b, err := json.Marshal(analyticsRequestBody(r))
			if err != nil || !write("event: request\ndata: "+string(b)+"\n\n") {
				return
			}
		}
	}
}
