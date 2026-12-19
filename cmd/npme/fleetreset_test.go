package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

// npme fleet-reset on a stopped managed instance: fleet tokens and their child tokens revoked, no fleet table and no
// fleet.* key left (identity included), audited.
func TestFleetReset(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openTestStore(t, dir)
	repo := fleetstore.NewRepo(st, time.Now)
	if err := repo.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	tokens := authz.NewTokens(st, time.Now)
	ft, err := tokens.CreateFleet(ctx, "Fleet controller home", "", []authz.Grant{{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, "INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at, root_id) VALUES ('child-1', 'c', 'h', '', 0, ?)", ft.ID); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"fleet.role": "managed", "fleet.membership": "{}", "fleet.identity": "sealed", "fleet.settings": "{}"} {
		if err := st.KVSet(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()

	var out bytes.Buffer
	if err := fleetReset(ctx, testEnv(dir, testMasterKey), nil, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Fleet role was managed; it is off now.", "fleet_instances", "Revoked 1 fleet token(s)", "remove it on the controller"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "restart it now") {
		t.Errorf("npme is not running, no restart needed:\n%s", out.String())
	}
	st = openTestStore(t, dir)
	defer st.Close()
	if tables, err := fleetstore.FleetTables(ctx, st); err != nil || len(tables) != 0 {
		t.Fatalf("fleet tables left: %v %v", tables, err)
	}
	if n := count(t, st, "SELECT COUNT(*) FROM kv WHERE key LIKE 'fleet.%'"); n != 0 {
		t.Errorf("%d fleet keys left", n)
	}
	if n := count(t, st, "SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL"); n != 0 {
		t.Errorf("%d tokens still active", n)
	}
	if n := count(t, st, "SELECT COUNT(*) FROM audit_log WHERE action = 'fleet.reset' AND actor_kind = 'system' AND actor_label = 'npme fleet-reset'"); n != 1 {
		t.Errorf("audit entries %d", n)
	}

	// while npme runs (the lock is held) the identity stays and a restart is asked for
	if err := st.KVSet(ctx, "fleet.identity", "sealed"); err != nil {
		t.Fatal(err)
	}
	lock, err := backup.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	out.Reset()
	if err := fleetReset(ctx, testEnv(dir, testMasterKey), nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "restart it now") || !strings.Contains(out.String(), "There were no fleet tables.") {
		t.Errorf("output:\n%s", out.String())
	}
	if _, ok, _ := st.KVGet(ctx, "fleet.identity"); !ok {
		t.Error("identity deleted while npme runs")
	}
}
