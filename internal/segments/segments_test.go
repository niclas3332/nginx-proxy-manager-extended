package segments

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

type recorder struct {
	mu        sync.Mutex
	published []events.Event
	resolved  []string
}

func (r *recorder) Publish(e events.Event) {
	r.mu.Lock()
	r.published = append(r.published, e)
	r.mu.Unlock()
}

func (r *recorder) Resolve(typ, key string) {
	r.mu.Lock()
	r.resolved = append(r.resolved, typ+" "+key)
	r.mu.Unlock()
}

func (r *recorder) counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.published), len(r.resolved)
}

var admin = authz.Principal{Kind: authz.PrincipalSession, Label: "admin"}

func TestSegments(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		role := ""
		s := New(Options{Store: st, Role: func(context.Context) (string, error) { return role, nil }})

		seg, err := s.Create(ctx, admin, "local", Segment{Name: " Retro plugin ", Filters: []string{"domain:is:Retro.Example", "browser:is:Java"}}, false)
		if err != nil {
			t.Fatal(err)
		}
		if seg.ID == "" || seg.Name != "Retro plugin" || seg.Range != "7d" || seg.Filters[0] != "domain:is:retro.example" || seg.UpdatedBy != "admin" {
			t.Fatalf("created %+v", seg)
		}
		list, err := s.List(ctx)
		if err != nil || len(list) != 1 || list[0].ID != seg.ID {
			t.Fatalf("list %+v, err %v", list, err)
		}

		if _, err := s.Create(ctx, admin, "", Segment{Name: "retro PLUGIN"}, false); !errors.Is(err, ErrExists) {
			t.Fatalf("duplicate name: err %v", err)
		}
		var ve *hosts.ValidationError
		if _, err := s.Create(ctx, admin, "", Segment{Name: "bad", Filters: []string{"path:is:/", "colour:is:red"}}, false); !errors.As(err, &ve) || ve.Field != "filters[1]" {
			t.Fatalf("bad filter: err %v", err)
		}
		if _, err := s.Create(ctx, admin, "", Segment{Name: "f", Fleet: true}, false); !errors.Is(err, ErrWrongRole) {
			t.Fatalf("fleet on an instance: err %v", err)
		}
		if _, err := s.Create(ctx, admin, "", Segment{Name: "a", Alert: &SegmentAlert{Metric: "share_403", Op: "above", Threshold: 120}}, false); !errors.As(err, &ve) || ve.Field != "alert.threshold" {
			t.Fatalf("share over 100: err %v", err)
		}
		role = fleet.RoleController
		f, err := s.Create(ctx, admin, "", Segment{Name: "fleet", Fleet: true, Host: "inst1:h1"}, false)
		if err != nil || !f.Fleet {
			t.Fatalf("fleet on a controller: %+v, err %v", f, err)
		}

		// update keeps the ID and the creation time; renaming onto another name is refused
		seg.Range = "30d"
		up, err := s.Update(ctx, admin, "", seg.ID, seg, false)
		if err != nil || up.Range != "30d" || up.CreatedAt != seg.CreatedAt {
			t.Fatalf("update %+v, err %v", up, err)
		}
		seg.Name = "FLEET"
		if _, err := s.Update(ctx, admin, "", seg.ID, seg, false); !errors.Is(err, ErrExists) {
			t.Fatalf("rename onto another name: err %v", err)
		}

		for i := len(list) + 1; i < MaxSegments; i++ {
			if _, err := s.Create(ctx, admin, "", Segment{Name: fmt.Sprintf("s%d", i)}, false); err != nil {
				t.Fatalf("segment %d: %v", i, err)
			}
		}
		if _, err := s.Create(ctx, admin, "", Segment{Name: "one too many"}, false); !errors.As(err, &ve) || ve.Field != "segments" {
			t.Fatalf("101st segment: err %v", err)
		}
		if _, err := s.Delete(ctx, admin, "", seg.ID, false); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Get(ctx, seg.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("deleted: err %v", err)
		}
	})
}

// splitJSON is a get-analytics-split answer.
func splitJSON(requests, s403 int64) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"requests":%d,"status":{"s2xx":%d,"s3xx":0,"s4xx":%d,"s403":%d,"s404":0,"s5xx":0}}`,
		requests, requests-s403, s403, s403))
}

func TestAlerts(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		rec := &recorder{}
		var mu sync.Mutex
		local := analytics.Split{} // the answer of this instance
		var lastFilter analytics.Filter
		setLocal := func(requests, s403 int64) {
			mu.Lock()
			local = analytics.Split{Requests: requests, Status: analytics.SplitStatus{S2xx: requests - s403, S4xx: s403, S403: &s403, S404: new(int64)}}
			mu.Unlock()
		}
		remote := map[string]json.RawMessage{}
		var asked []url.Values
		role := ""
		s := New(Options{Store: st, Events: rec,
			Role: func(context.Context) (string, error) { return role, nil },
			Split: func(_ context.Context, f analytics.Filter) (analytics.Split, error) {
				mu.Lock()
				defer mu.Unlock()
				lastFilter = f
				return local, nil
			},
			Fleet: func(_ context.Context, sel string, q url.Values) []fleet.LiveEntry {
				mu.Lock()
				defer mu.Unlock()
				asked = append(asked, q)
				return []fleet.LiveEntry{
					{ID: "i1", Name: "edge", State: fleet.ListOnline, Body: remote["i1"]},
					{ID: "i2", Name: "web", State: fleet.ListOnline, Body: remote["i2"]},
					{ID: "i3", Name: "old", State: fleet.ListVersionMismatch},
					{ID: "i4", Name: "down", State: fleet.ListOffline, Error: "instance_offline"},
				}
			},
		})

		seg, err := s.Create(ctx, admin, "", Segment{Name: "Plugin", Filters: []string{"browser:is:Java"}, Traffic: "remote",
			Alert: &SegmentAlert{Enabled: true, Metric: "share_403", Op: "above", Threshold: 20}}, false)
		if err != nil {
			t.Fatal(err)
		}
		if seg.Alert.WindowMinutes != 60 || seg.Alert.MinRequests != 20 {
			t.Fatalf("alert defaults %+v", seg.Alert)
		}

		setLocal(10, 5) // 50 %, but below the minimum of 20 requests
		s.Evaluate(ctx)
		if p, r := rec.counts(); p != 0 || r != 0 {
			t.Fatalf("10 requests: %d published, %d resolved", p, r)
		}
		if len(lastFilter.Conds) != 1 || lastFilter.Traffic == nil || lastFilter.To.Sub(lastFilter.From) != time.Hour {
			t.Fatalf("filter %+v", lastFilter)
		}

		setLocal(30, 10) // 33.3 % of 30 requests
		s.Evaluate(ctx)
		s.Evaluate(ctx) // still above: no second event
		if p, r := rec.counts(); p != 1 || r != 0 {
			t.Fatalf("30 requests: %d published, %d resolved", p, r)
		}
		e := rec.published[0]
		if e.Type != events.SegmentAlert || e.Key != seg.ID || e.Fields["value"] != "33.3" || e.Fields["threshold"] != "20" ||
			e.Title != `Saved filter "Plugin": 403 share 33.3 % (above 20 %) in the last 60 min` || len(e.HostIDs) != 0 {
			t.Fatalf("event %+v", e)
		}

		setLocal(30, 3) // 10 %: back below
		s.Evaluate(ctx)
		if p, r := rec.counts(); p != 1 || r != 1 || rec.resolved[0] != events.SegmentAlert+" "+seg.ID {
			t.Fatalf("back below: %d published, resolved %v", p, rec.resolved)
		}

		// a fleet segment on the controller: this instance plus two online instances, the others are named
		role = fleet.RoleController
		fs, err := s.Create(ctx, admin, "", Segment{Name: "Fleet plugin", Fleet: true, Filters: []string{"browser:is:Java"},
			Alert: &SegmentAlert{Enabled: true, Metric: "share_403", Op: "above", Threshold: 20}}, false)
		if err != nil {
			t.Fatal(err)
		}
		setLocal(10, 0)
		remote["i1"], remote["i2"] = splitJSON(10, 4), splitJSON(10, 4) // 8 of 30 = 26.7 %; each part alone is below 20 requests
		s.Evaluate(ctx)
		if p, _ := rec.counts(); p != 2 {
			t.Fatalf("fleet: %d published", p)
		}
		e = rec.published[1]
		if e.Key != fs.ID || e.Fields["value"] != "26.7" || e.Fields["skipped"] != "old, down" || !strings.Contains(e.Message, "old, down") {
			t.Fatalf("fleet event %+v", e)
		}
		if q := asked[len(asked)-1]; q.Get("filter") != "browser:is:Java" || q.Get("from") == "" {
			t.Fatalf("fleet query %v", q)
		}

		// the role is gone: the fleet alert is resolved and the fleet segment no longer evaluated
		role = ""
		s.Evaluate(ctx)
		if _, r := rec.counts(); r != 2 || rec.resolved[1] != events.SegmentAlert+" "+fs.ID {
			t.Fatalf("role gone: resolved %v", rec.resolved)
		}
	})
}
