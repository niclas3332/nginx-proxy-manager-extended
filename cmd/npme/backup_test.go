package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/server"
)

func TestServeLoop(t *testing.T) {
	ctx := context.Background()
	var calls []string
	apply := func(context.Context) error { calls = append(calls, "apply"); return nil }
	results := []error{server.ErrRestart, nil}
	run := func(context.Context) error {
		calls = append(calls, "run")
		r := results[0]
		results = results[1:]
		return r
	}
	if err := serveLoop(ctx, run, apply); err != nil || strings.Join(calls, ",") != "apply,run,apply,run" {
		t.Fatalf("restart once: err %v, calls %v", err, calls)
	}

	calls = nil
	boom := errors.New("boom")
	err := serveLoop(ctx, func(context.Context) error { calls = append(calls, "run"); return boom }, apply)
	if !errors.Is(err, boom) || strings.Join(calls, ",") != "apply,run" {
		t.Fatalf("run error: err %v, calls %v", err, calls)
	}

	calls = nil
	err = serveLoop(ctx, run, func(context.Context) error { calls = append(calls, "apply"); return boom })
	if !errors.Is(err, boom) || strings.Join(calls, ",") != "apply" {
		t.Fatalf("apply error: err %v, calls %v", err, calls)
	}

	calls = nil
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	err = serveLoop(cctx, func(context.Context) error { calls = append(calls, "run"); cancel(); return server.ErrRestart }, apply)
	if err != nil || strings.Join(calls, ",") != "apply,run" {
		t.Fatalf("stopped while restarting: err %v, calls %v", err, calls)
	}
}

func TestRestoreCommand(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	getenv := testEnv(dir, testMasterKey)
	st := openTestStore(t, dir)
	for _, q := range []string{
		`INSERT INTO hosts (id, kind, name, enabled, config_json, snippet, access_list_id, network_json, proxy_profiles_json, created_at, updated_at) VALUES ('h1', 'proxy', 'web', 1, '{}', '', '', '{}', 'null', 1, 1)`,
		`INSERT INTO host_domains (domain, host_id) VALUES ('one.example.test', 'h1')`,
	} {
		if _, err := st.DB.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()

	var out bytes.Buffer
	if err := backupCmd(ctx, getenv, nil, &out); err != nil {
		t.Fatal(err)
	}
	name := regexp.MustCompile(`npme-\d{8}T\d{6}Z-manual\.npmebak`).FindString(out.String())
	if name == "" {
		t.Fatalf("no backup name in %q", out.String())
	}
	st = openTestStore(t, dir)
	for _, q := range []string{`DELETE FROM host_domains WHERE host_id = 'h1'`, `DELETE FROM hosts WHERE id = 'h1'`} {
		if _, err := st.DB.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()

	if f, err := os.Open(os.DevNull); err == nil {
		if isTerminal(int(f.Fd())) {
			t.Error("/dev/null counts as a terminal")
		}
		_ = f.Close()
	}
	err := restoreCmd(ctx, getenv, []string{name}, strings.NewReader(""), &bytes.Buffer{}, false)
	if err == nil || !strings.Contains(err.Error(), "use --yes") {
		t.Fatalf("without --yes: %v", err)
	}
	lock, err := backup.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	err = restoreCmd(ctx, getenv, []string{name, "--yes"}, nil, &bytes.Buffer{}, false)
	_ = lock.Release()
	if err == nil || !strings.Contains(err.Error(), "npme is running") {
		t.Fatalf("while locked: %v", err)
	}

	out.Reset()
	if err := restoreCmd(ctx, getenv, []string{name, "--yes"}, nil, &out, false); err != nil {
		t.Fatalf("restore: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "restored") {
		t.Errorf("output %q", out.String())
	}
	st = openTestStore(t, dir)
	defer st.Close()
	if n := count(t, st, "SELECT COUNT(*) FROM hosts WHERE id = 'h1'"); n != 1 {
		t.Errorf("host not restored: %d", n)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "backups", "npme-*-pre_restore.npmebak")); len(m) != 1 {
		t.Errorf("pre_restore backups: %v", m)
	}
}
