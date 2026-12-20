package fleet_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

// monitorsAPI is the REST API of a managed instance in TestStatusFeed: GET /api/v1/uptime/monitors lists the
// instance's monitors (id and name), everything else 404.
type monitorsAPI struct{ up *uptime.Service }

func (a monitorsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/api/v1/uptime/monitors" {
		http.NotFound(w, r)
		return
	}
	list, err := a.up.ListMonitors(r.Context(), uptime.MonitorFilter{})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	type mon struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	out := struct {
		Monitors []mon `json:"monitors"`
	}{Monitors: []mon{}}
	for _, v := range list {
		out.Monitors = append(out.Monitors, mon{v.ID, v.Name})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// TestStatusFeed runs the status feed with a controller and two managed instances in process: a page on alpha lists a
// monitor of beta by names only; one run stores beta's IDs, a snapshot and fetched_at; a changed notice of beta
// naming list-uptime-monitors starts a run within 5 s; an entry edited on alpha between the controller's read and its
// feed is not overwritten; beta's preset without uptime:read gives missing_scope and keeps the snapshot; beta offline
// gives instance_offline and keeps the snapshot.
func TestStatusFeed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	client := tmp.Client()
	tmp.Close()
	actor := proxy.Actor{Principal: authz.Principal{Kind: authz.PrincipalSession, UserID: "u", Label: "admin"}, IP: "192.0.2.1"}

	type member struct {
		key     ssh.Signer
		repo    *fleetstore.Repo
		up      *uptime.Service
		m       *fleet.Member
		notices *fleet.Notices
		text    string // connection text
		stop    func()
	}
	newMember := func(name string) *member {
		s := open(t)
		mb := &member{key: testKey(t), repo: fleetstore.NewRepo(s, nil), notices: fleet.NewNotices(0)}
		mb.up = uptime.New(uptime.Options{Store: s, Log: quiet()})
		entries := fleet.NewStatusEntries(mb.repo, nil)
		mb.up.SetPageExtras(entries)
		mb.m = fleet.NewMember(fleet.MemberOptions{
			Repo: mb.repo, Identity: mb.key, Tokens: authz.NewTokens(s, time.Now), Version: "dev", HTTPClient: client,
			API: monitorsAPI{mb.up}, Name: func(context.Context) string { return name }, Log: quiet(),
			Health:        func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} },
			StatusEntries: entries, StatusUptime: mb.up, Notices: mb.notices,
			BackoffMin: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond,
		})
		sock := fleet.NewSocket(fleet.SocketOptions{Repo: mb.repo, Identity: mb.key, Limiter: auth.NewLoginLimiter(time.Now),
			Pair: mb.m.Pair, Member: mb.m})
		srv := httptest.NewTLSServer(sock.Handler())
		t.Cleanup(srv.Close)
		mctx, mstop := context.WithCancel(ctx)
		ran := make(chan struct{})
		go func() { mb.m.Run(mctx); close(ran) }()
		var once sync.Once
		mb.stop = func() { once.Do(func() { mstop(); <-ran }) }
		t.Cleanup(mb.stop)
		secret, _, err := fleet.NewPairing(ctx, mb.repo, time.Now(), "")
		if err != nil {
			t.Fatal(err)
		}
		mb.text = fleet.ConnText{URL: srv.URL + "/api/fleet/connect", HostKeyFP: fleet.Fingerprint(mb.key.PublicKey()),
			Secret: secret}.Encode()
		return mb
	}
	alpha, beta := newMember("alpha"), newMember("beta")

	cs := open(t)
	if err := fleetstore.Migrate(ctx, cs.DB, cs.Dialect); err != nil {
		t.Fatal(err)
	}
	crepo := fleetstore.NewRepo(cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	var ctrl *fleet.Controller
	cup := uptime.New(uptime.Options{Store: cs, Log: quiet()})
	centries := fleet.NewStatusEntries(crepo, nil)
	cup.SetPageExtras(centries)
	cache := fleet.NewCache(fleet.CacheOptions{Repo: crepo, Log: quiet(),
		Do: func(ctx context.Context, id string, req *http.Request) (*http.Response, error) {
			return ctrl.Do(ctx, id, req)
		}})
	ctrl = fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: testKey(t), Version: "dev", HTTPClient: client, Log: quiet(), Cache: cache,
		Name:          func(context.Context) string { return "home" },
		StatusEntries: centries, StatusUptime: cup,
		BackoffMin: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond,
	})
	cctx, cstop := context.WithCancel(ctx)
	cran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(cran) }()
	defer func() { cstop(); <-cran }()

	ids := map[string]string{}
	for name, mb := range map[string]*member{"alpha": alpha, "beta": beta} {
		inst, err := ctrl.Add(ctx, actor.Principal, mb.text, name)
		if err != nil {
			t.Fatalf("add %s: %v", name, err)
		}
		ids[name] = inst.ID
	}
	for name, id := range ids {
		waitFor(t, ctx, name+" online", func() bool { _, ok, _, _ := ctrl.Lookup(id); return ok })
	}

	mon := uptime.DefaultMonitor(uptime.TypeHTTP)
	mon.Name = "API"
	mon.HTTP.URL = "https://api.example.test/health"
	view, err := beta.up.CreateMonitor(ctx, actor, mon, false)
	if err != nil {
		t.Fatal(err)
	}
	page := func(name, monitor string) uptime.StatusPage {
		return uptime.StatusPage{Name: name, Title: "Status", HistoryDays: 30,
			Monitors: []uptime.StatusPageMonitor{{InstanceName: "beta", MonitorName: monitor, Label: monitor}}}
	}
	p1, err := alpha.up.CreateStatusPage(ctx, actor, page("one", "API"), false)
	if err != nil {
		t.Fatal(err)
	}
	// an entry still naming beta's old ID (beta removed and paired again) and an entry naming alpha itself
	repaired, err := alpha.up.CreateStatusPage(ctx, actor, uptime.StatusPage{Name: "repaired", Title: "Status", HistoryDays: 30,
		Monitors: []uptime.StatusPageMonitor{{Instance: "old-instance", InstanceName: "beta", MonitorID: "old-monitor",
			MonitorName: "API", Label: "API"}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	self, err := alpha.up.CreateStatusPage(ctx, actor, uptime.StatusPage{Name: "self", Title: "Status", HistoryDays: 30,
		Monitors: []uptime.StatusPageMonitor{{InstanceName: "alpha", MonitorName: "API", Label: "API"}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	rowOf := func(repo *fleetstore.Repo, pageID string) fleetstore.StatusEntry {
		t.Helper()
		rows, err := repo.StatusEntries(ctx, []string{pageID})
		if err != nil || len(rows) != 1 {
			t.Fatalf("rows of %s: %+v %v", pageID, rows, err)
		}
		return rows[0]
	}
	row := func(pageID string) fleetstore.StatusEntry { t.Helper(); return rowOf(alpha.repo, pageID) }

	// one run resolves the names to beta's IDs and stores a snapshot
	ctrl.StatusChanged()
	waitFor(t, ctx, "the entry fed", func() bool { r := row(p1.ID); return r.FetchedAt > 0 })
	r1 := row(p1.ID)
	if r1.InstanceID != ids["beta"] || r1.InstanceName != "beta" || r1.MonitorID != view.ID || r1.MonitorName != "API" ||
		r1.Snapshot == "" || r1.Error != "" {
		t.Fatalf("fed entry %+v", r1)
	}
	var snap uptime.PublicSnapshot
	if err := json.Unmarshal([]byte(r1.Snapshot), &snap); err != nil || len(snap.Days) != 30 {
		t.Fatalf("snapshot %s: %v", r1.Snapshot, err)
	}
	waitFor(t, ctx, "the re-paired entry fed", func() bool { return row(repaired.ID).FetchedAt > 0 })
	if r := row(repaired.ID); r.InstanceID != ids["beta"] || r.MonitorID != view.ID || r.Error != "" {
		t.Fatalf("entry with an old instance ID %+v", r)
	}
	if r := row(self.ID); r.Error != fleet.FeedSameInstance || r.Snapshot != "" {
		t.Fatalf("entry naming its own instance %+v", r)
	}

	// a changed notice of beta naming list-uptime-monitors starts a run within 5 s
	time.Sleep(2500 * time.Millisecond) // runs asked for before are done
	before := row(p1.ID).FetchedAt
	start := time.Now()
	beta.notices.Mark("list-uptime-monitors")
	waitFor(t, ctx, "a run after the notice", func() bool { return row(p1.ID).FetchedAt > before })
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the run came %v after the notice", took)
	}

	// a page saved on the controller itself (a REST write through StatusWrites) is fed within 5 s
	var cpage uptime.StatusPage
	save := fleet.StatusWrites(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		cpage, err = cup.CreateStatusPage(r.Context(), actor, page("home", "API"), false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}), ctrl.StatusChanged)
	rec := httptest.NewRecorder()
	start = time.Now()
	save.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/status-pages", nil))
	if rec.Code != http.StatusCreated {
		t.Fatalf("save on the controller: %d %s", rec.Code, rec.Body)
	}
	waitFor(t, ctx, "the controller's page fed", func() bool { return rowOf(crepo, cpage.ID).FetchedAt > 0 })
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the controller's page was fed %v after the save", took)
	}
	if r := rowOf(crepo, cpage.ID); r.InstanceID != ids["beta"] || r.MonitorID != view.ID || r.Error != "" {
		t.Fatalf("entry on the controller %+v", r)
	}

	// an entry edited on alpha between the controller's read and its feed is not overwritten
	p2, err := alpha.up.CreateStatusPage(ctx, actor, page("two", "API"), false)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.StatusChanged()
	waitFor(t, ctx, "the second page fed", func() bool { return row(p2.ID).MonitorID != "" })
	call := func(method, path string, body []byte) []byte {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
		resp, err := ctrl.Do(ctx, ids["alpha"], req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
		}
		return b
	}
	var got struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(call(http.MethodGet, "/fleet/status-entries", nil), &got); err != nil {
		t.Fatal(err)
	}
	var match map[string]any
	for _, e := range got.Entries {
		if e["page_id"] == p2.ID {
			match = e
		}
	}
	if match == nil || match["history_days"] != float64(30) || match["monitor_id"] != view.ID {
		t.Fatalf("entries %+v", got.Entries)
	}
	delete(match, "history_days")
	if _, err := alpha.up.UpdateStatusPage(ctx, actor, p2.ID, page("two", "Other"), false); err != nil {
		t.Fatal(err)
	}
	feeds, _ := json.Marshal(map[string]any{"feeds": []any{map[string]any{
		"match":    match,
		"set":      map[string]any{"instance_id": ids["beta"], "instance_name": "beta", "monitor_id": view.ID, "monitor_name": "API", "error": ""},
		"snapshot": snap, "fetched_at": time.Now().UnixMilli(),
	}}})
	var put struct {
		Updated int `json:"updated"`
	}
	if err := json.Unmarshal(call(http.MethodPut, "/fleet/status-feeds", feeds), &put); err != nil || put.Updated != 0 {
		t.Fatalf("feed of an edited entry: %+v %v", put, err)
	}
	if r := row(p2.ID); r.MonitorName != "Other" || r.MonitorID != "" || r.Snapshot != "" {
		t.Fatalf("the edited entry was overwritten: %+v", r)
	}

	// beta's preset without uptime:read: missing_scope, the stored snapshot stays
	r1 = row(p1.ID)
	if err := beta.m.SetPreset(ctx, actor.Principal, "analytics-readonly"); err != nil {
		t.Fatal(err)
	}
	ctrl.StatusChanged()
	waitFor(t, ctx, "missing_scope", func() bool { return row(p1.ID).Error == fleet.FeedMissingScope })
	if r := row(p1.ID); r.Snapshot != r1.Snapshot || r.FetchedAt != r1.FetchedAt || r.MonitorID != view.ID {
		t.Fatalf("entry without the right %+v", r)
	}

	// beta offline: instance_offline, the stored snapshot stays
	beta.stop()
	waitFor(t, ctx, "beta offline", func() bool { _, _, connected, _ := ctrl.Lookup(ids["beta"]); return !connected })
	ctrl.StatusChanged()
	waitFor(t, ctx, "instance_offline", func() bool { return row(p1.ID).Error == fleet.FeedInstanceOffline })
	if r := row(p1.ID); r.Snapshot != r1.Snapshot || r.FetchedAt != r1.FetchedAt || r.InstanceID != ids["beta"] {
		t.Fatalf("entry of an offline instance %+v", r)
	}
}
