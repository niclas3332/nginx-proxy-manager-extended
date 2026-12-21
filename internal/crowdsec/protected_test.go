package crowdsec

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
)

// machineLAPI is a fake LAPI with the machine API: the watcher login and DELETE /v1/decisions?value= (recorded with
// the Authorization header); the stream goes to fakeLAPI.
type machineLAPI struct {
	*fakeLAPI
	mu      sync.Mutex
	deletes []string // "<value> <Authorization>"
	fail    bool     // DELETE answers 500
}

func (m *machineLAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/watchers/login":
		fmt.Fprintf(w, `{"code":200,"token":"machine-jwt","expire":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	case r.Method == http.MethodDelete && r.URL.Path == "/v1/decisions":
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		m.deletes = append(m.deletes, r.URL.Query().Get("value")+" "+r.Header.Get("Authorization"))
		fmt.Fprint(w, `{"nbDeleted":"1"}`)
	default:
		m.fakeLAPI.ServeHTTP(w, r)
	}
}

func (m *machineLAPI) got() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.deletes)
}

// ownProtector is a Blocker with own addresses: protected addresses are never blocked, own ones also get their LAPI
// decisions deleted.
type ownProtector struct{ protected, own map[string]bool }

func (p ownProtector) Blockable(a netip.Addr) bool { return !p.protected[a.String()] }
func (p ownProtector) OwnAddr(a netip.Addr) bool   { return p.own[a.String()] }

// protect makes a never blocked; own also makes it an own address.
func (p ownProtector) protect(a string, own bool) {
	p.protected[a] = true
	if own {
		p.own[a] = true
	}
}

func newOwnProtector() ownProtector {
	return ownProtector{protected: map[string]bool{}, own: map[string]bool{}}
}

type protFixture struct {
	svc  *Service
	lapi *machineLAPI
	clk  *clock
	aud  *audit.Logger
	prot ownProtector
}

// newProtFixture: CrowdSec on with machine credentials; 192.0.2.10 and 192.0.2.11 are own addresses (never banned).
func newProtFixture(t *testing.T, removeProtected, machine bool) *protFixture {
	t.Helper()
	st := sqliteStore(t)
	f := newFixture(t, st, filepath.Join(t.TempDir(), "blocks-cs"))
	lapi := &machineLAPI{fakeLAPI: &fakeLAPI{startup: stream(nil, nil), delta: stream(nil, nil)}}
	srv := httptest.NewServer(lapi)
	t.Cleanup(srv.Close)
	aud := audit.NewLogger(st, f.clk.now)
	f.svc.o.Audit = aud
	prot := newOwnProtector()
	prot.protect("192.0.2.10", true)
	prot.protect("192.0.2.11", true)
	f.svc.o.Blocker = prot
	key, set := testKey, Settings{Enabled: true, LAPIURL: srv.URL, RemoveProtected: removeProtected}
	sec := Secrets{Key: &key}
	if machine {
		pw := "fake-machine-password"
		set.MachineID, sec.MachinePassword = "npme", &pw
	}
	if _, _, _, err := f.svc.Save(context.Background(), set, sec, false, false); err != nil {
		t.Fatal(err)
	}
	return &protFixture{svc: f.svc, lapi: lapi, clk: f.clk, aud: aud, prot: prot}
}

// drain runs the queued deletes (the RunProtected worker) on this goroutine.
func (f *protFixture) drain(ctx context.Context) {
	for {
		select {
		case r := <-f.svc.prot.queue:
			f.svc.removeProtected(ctx, r)
		default:
			return
		}
	}
}

// TestProtectedDecisionRemoved: a ban of a never-banned address in the stream is deleted once by value with the
// machine token, is never a marker file, and the removal is audited and counted.
func TestProtectedDecisionRemoved(t *testing.T) {
	ctx := context.Background()
	f := newProtFixture(t, true, true)
	f.lapi.set(0, stream([]string{dec(1, "Ip", "ban", "192.0.2.10", "4h"), dec(2, "Ip", "ban", "203.0.113.5", "4h")}, nil), stream(nil, nil))
	f.svc.step(ctx)
	f.drain(ctx)
	if got := f.lapi.got(); !slices.Equal(got, []string{"192.0.2.10 Bearer machine-jwt"}) {
		t.Fatalf("deletes %v", got)
	}
	if got := names(t, f.svc.o.Dir); !slices.Equal(got, []string{"203.0.113.5", "::ffff:203.0.113.5"}) {
		t.Fatalf("files %v", got)
	}
	entries, err := f.aud.List(ctx, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Action != "crowdsec.decision_removed_protected" || entries[0].TargetID != "1" ||
		fmt.Sprint(entries[0].Details) != "map[origin:CAPI scenario:crowdsecurity/ssh-bf value:192.0.2.10]" || entries[0].ActorKind != "system" {
		t.Fatalf("audit %+v", entries)
	}
	if s := f.svc.Status(); s.ProtectedRemoved24h != 1 || s.ProtectedError != "" {
		t.Fatalf("status %+v", s)
	}
	if l, _ := f.svc.Decisions("192.0.2.10", 10); len(l) != 0 {
		t.Fatalf("a removed decision is still listed: %+v", l)
	}
}

// TestProtectedRemovalThrottled: the same address again within 5 minutes is not deleted a second time; after 5 minutes
// it is. A failed delete sets protected_error and is retried after the throttle.
func TestProtectedRemovalThrottled(t *testing.T) {
	ctx := context.Background()
	f := newProtFixture(t, true, true)
	f.lapi.set(0, stream([]string{dec(1, "Ip", "ban", "192.0.2.10", "4h")}, nil), stream([]string{dec(2, "Ip", "ban", "192.0.2.10", "4h")}, nil))
	f.svc.step(ctx) // full: id 1
	f.drain(ctx)
	f.clk.t = f.clk.t.Add(4 * time.Minute)
	f.svc.step(ctx) // delta: id 2, same address
	f.drain(ctx)
	if got := f.lapi.got(); len(got) != 1 {
		t.Fatalf("within 5 minutes: %v", got)
	}
	f.clk.t = f.clk.t.Add(time.Minute)
	f.lapi.set(0, "", stream(nil, nil))
	f.lapi.mu.Lock()
	f.lapi.fail = true
	f.lapi.mu.Unlock()
	f.svc.step(ctx) // id 2 is still listed: queued again after 5 minutes, the delete fails
	f.drain(ctx)
	if s := f.svc.Status(); s.ProtectedError != "HTTP 500" {
		t.Fatalf("status after a failed delete %+v", s)
	}
	f.lapi.mu.Lock()
	f.lapi.fail = false
	f.lapi.mu.Unlock()
	f.svc.step(ctx) // failed just now: throttled
	f.drain(ctx)
	if got := f.lapi.got(); len(got) != 1 {
		t.Fatalf("right after the failure: %v", got)
	}
	f.clk.t = f.clk.t.Add(5 * time.Minute)
	f.svc.step(ctx)
	f.drain(ctx)
	if got := f.lapi.got(); len(got) != 2 || f.svc.Status().ProtectedError != "" || f.svc.Status().ProtectedRemoved24h != 2 {
		t.Fatalf("after the throttle: %v %+v", got, f.svc.Status())
	}
}

// TestProtectedNeedsMachine: without machine credentials nothing is deleted; the decision is skipped as protected.
func TestProtectedNeedsMachine(t *testing.T) {
	ctx := context.Background()
	f := newProtFixture(t, true, false)
	f.lapi.set(0, stream([]string{dec(1, "Ip", "ban", "192.0.2.10", "4h")}, nil), stream(nil, nil))
	f.svc.step(ctx)
	f.drain(ctx)
	if got := f.lapi.got(); len(got) != 0 {
		t.Fatalf("deletes %v", got)
	}
	if s := f.svc.Status(); s.Skipped[SkipProtected] != 1 || s.Addresses != 0 {
		t.Fatalf("status %+v", s)
	}
}

// TestProtectedOff: remove_protected false deletes nothing.
func TestProtectedOff(t *testing.T) {
	ctx := context.Background()
	f := newProtFixture(t, false, true)
	f.lapi.set(0, stream([]string{dec(1, "Ip", "ban", "192.0.2.10", "4h")}, nil), stream(nil, nil))
	f.svc.step(ctx)
	f.drain(ctx)
	if got := f.lapi.got(); len(got) != 0 || f.svc.Status().Skipped[SkipProtected] != 1 {
		t.Fatalf("deletes %v status %+v", got, f.svc.Status())
	}
}

// TestProtectedRangeKept: a range decision is never deleted, whether it covers only never-banned addresses (skipped as
// protected) or some (applied to the others).
func TestProtectedRangeKept(t *testing.T) {
	ctx := context.Background()
	f := newProtFixture(t, true, true)
	f.prot.protect("192.0.2.8", true)
	f.prot.protect("192.0.2.9", true)
	f.lapi.set(0, stream([]string{dec(1, "Range", "ban", "192.0.2.8/30", "4h"), dec(2, "Range", "ban", "192.0.2.8/29", "4h")}, nil), stream(nil, nil))
	f.svc.step(ctx)
	f.drain(ctx)
	if got := f.lapi.got(); len(got) != 0 {
		t.Fatalf("deletes %v", got)
	}
	if s := f.svc.Status(); s.Skipped[SkipProtected] != 1 || s.Addresses != 4 {
		t.Fatalf("status %+v", s)
	}
}

// TestProtectedAfterNeverBanChange: an address that becomes never banned later (a hostname allow entry resolved to
// it) gets its active decision deleted at the next step, which the never-ban change starts through Nudge.
func TestProtectedAfterNeverBanChange(t *testing.T) {
	ctx := context.Background()
	f := newProtFixture(t, true, true)
	f.lapi.set(0, stream([]string{dec(1, "Ip", "ban", "198.51.100.7", "4h")}, nil), stream(nil, nil))
	f.svc.step(ctx)
	f.drain(ctx)
	if got := f.lapi.got(); len(got) != 0 || len(names(t, f.svc.o.Dir)) != 2 {
		t.Fatalf("before: deletes %v files %v", got, names(t, f.svc.o.Dir))
	}
	f.prot.protect("198.51.100.7", true) // the hostname entry resolved to this address; the scanner calls Nudge
	f.svc.Nudge()
	select {
	case <-f.svc.wake:
	default:
		t.Fatal("Nudge did not wake Run")
	}
	f.svc.step(ctx)
	f.drain(ctx)
	if got := f.lapi.got(); !slices.Equal(got, []string{"198.51.100.7 Bearer machine-jwt"}) || len(names(t, f.svc.o.Dir)) != 0 {
		t.Fatalf("after: deletes %v files %v", got, names(t, f.svc.o.Dir))
	}
}

// TestProtectedNotOwn: a never-banned address that is not an own address (a trusted proxy profile, a private range)
// keeps its decision at the LAPI: it is only skipped as protected locally.
func TestProtectedNotOwn(t *testing.T) {
	ctx := context.Background()
	f := newProtFixture(t, true, true)
	f.prot.protect("198.51.100.20", false) // inside a proxy profile
	f.prot.protect("10.0.0.5", false)      // never_block_private
	f.lapi.set(0, stream([]string{dec(1, "Ip", "ban", "198.51.100.20", "4h"), dec(2, "Ip", "ban", "10.0.0.5", "4h")}, nil), stream(nil, nil))
	f.svc.step(ctx)
	f.drain(ctx)
	if got := f.lapi.got(); len(got) != 0 {
		t.Fatalf("deletes %v", got)
	}
	if s := f.svc.Status(); s.Skipped[SkipProtected] != 2 || s.Addresses != 0 || s.ProtectedRemoved24h != 0 {
		t.Fatalf("status %+v", s)
	}
}
