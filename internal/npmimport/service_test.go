package npmimport

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/npmimport/npmtest"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// badApplier rejects every state with a host for bad.example.test, as nginx -t would. A host for nofile.example.test
// gets an [emerg] line that names no file.
type badApplier struct{}

type okPending struct{}

func (okPending) Diff() string    { return "ok" }
func (okPending) Activate() error { return nil }
func (okPending) Discard()        {}

func (badApplier) Prepare(_ context.Context, st hosts.State) (proxy.Pending, error) {
	// A [warn] line for another host comes first, as nginx prints it; only the [emerg] line names the bad host.
	warn, bad := "", ""
	for _, h := range st.Hosts {
		switch {
		case slices.Contains(h.Domains, "bad.example.test"):
			bad = "nginx: [emerg] unknown directive \"x\" in /gen/http/" + h.ID + ".conf:3\n"
		case slices.Contains(h.Domains, "nofile.example.test"):
			bad = "nginx: [emerg] could not build server_names_hash, you should increase server_names_hash_bucket_size: 64\n"
		case warn == "" && h.Kind != hosts.KindStream:
			warn = "nginx: [warn] protocol options redefined in /gen/http/" + h.ID + ".conf:7\n"
		}
	}
	if bad != "" {
		return nil, &nginx.TestError{Output: warn + bad}
	}
	return okPending{}, nil
}

func (badApplier) RedactedDiff(hosts.State, hosts.State) (string, error) { return "ok", nil }

type noReload struct{}

func (noReload) Apply(context.Context) error { return nil }

func item(t *testing.T, p Plan, key string) Item {
	t.Helper()
	for _, it := range p.Items {
		if it.Key == key {
			return it
		}
	}
	t.Fatalf("no item %s", key)
	return Item{}
}

func hasIssue(it Item, code, text string) bool {
	return slices.ContainsFunc(it.Issues, func(i Issue) bool { return i.Code == code && strings.Contains(i.Message, text) })
}

func TestPreviewCheckLoop(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	now := func() time.Time { return time.Now() }
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	al := audit.NewLogger(s, now)
	ps := proxy.NewService(s, hosts.NewRepo(s, now), badApplier{}, al, []int{8080, 8443, 8081})
	cs := certs.NewService(s, certs.NewRepo(s, box, now), nil, t.TempDir(), noReload{}, al, now)
	svc := New(Deps{Proxy: ps, Certs: cs, Audit: al, WorkDir: filepath.Join(t.TempDir(), "import"), ImportPath: t.TempDir(), Now: now})

	held, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	port := held.Addr().(*net.TCPAddr).Port

	fx := npmtest.Default(t)
	bad := map[string]any{}
	for k, v := range fx.Rows["proxy_host"][1] {
		bad[k] = v
	}
	bad["id"], bad["domain_names"], bad["certificate_id"], bad["enabled"] = 7, `["bad.example.test"]`, 0, 1
	fx.Rows["proxy_host"] = append(fx.Rows["proxy_host"], bad)
	fx.Rows["stream"] = append(fx.Rows["stream"], map[string]any{"id": 2, "is_deleted": 0, "incoming_port": port,
		"forwarding_host": "198.51.100.6", "forwarding_port": 25, "tcp_forwarding": 1, "udp_forwarding": 0, "enabled": 1, "certificate_id": 0, "meta": "{}"})

	a := proxy.Actor{Principal: authz.Principal{Kind: authz.PrincipalSession, UserID: "u1", Label: "admin"}}

	// An [emerg] line without a file: the [warn] line names an innocent host, so nothing is blocked and the check fails.
	nofile := npmtest.Default(t)
	row := map[string]any{}
	for k, v := range nofile.Rows["proxy_host"][1] {
		row[k] = v
	}
	row["id"], row["domain_names"], row["certificate_id"], row["enabled"] = 8, `["nofile.example.test"]`, 0, 1
	nofile.Rows["proxy_host"] = append(nofile.Rows["proxy_host"], row)
	if sess, err := svc.OpenUpload(ctx, a, bytes.NewReader(npmtest.Archive(t, nofile, "tgz"))); err != nil || sess.Check.Err == nil ||
		slices.ContainsFunc(sess.Plan.Items, func(it Item) bool { return it.Status == StatusBlocked }) {
		t.Fatalf("[emerg] without a file: err %v, check %+v, plan %+v", err, sess.Check, sess.Plan.Items)
	}

	sess, err := svc.OpenUpload(ctx, a, bytes.NewReader(npmtest.Archive(t, fx, "tgz")))
	if err != nil {
		t.Fatal(err)
	}
	if !sess.Check.OK || sess.Check.Err != nil {
		t.Fatalf("check: %+v", sess.Check)
	}
	if it := item(t, sess.Plan, "proxy_host:7"); it.Status != StatusBlocked || !hasIssue(it, "nginx_rejected", ": nginx: [emerg]") {
		t.Fatalf("proxy_host:7: %+v", it)
	}
	for _, it := range sess.Plan.Items {
		if it.Key != "proxy_host:7" && hasIssue(it, "nginx_rejected", "") {
			t.Fatalf("%s blocked by another host's nginx error: %+v", it.Key, it)
		}
	}
	if it := item(t, sess.Plan, "stream:2"); it.Status != StatusBlocked || !hasIssue(it, "port_unavailable", "") {
		t.Fatalf("stream:2: %+v", it)
	}
	sel := sess.Plan.DefaultSelection()
	if slices.Contains(sel, "proxy_host:7") || slices.Contains(sel, "stream:2") {
		t.Fatalf("default selection: %v", sel)
	}

	res, err := svc.Run(ctx, a, RunInput{SessionID: sess.ID, Selection: sel}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.DryRun || res.Counts["hosts"] == 0 {
		t.Fatalf("dry run: %+v", res)
	}
	if hs, _ := ps.ListHosts(ctx); len(hs) != 0 {
		t.Fatalf("dry run stored %d hosts", len(hs))
	}

	if _, err := svc.Run(ctx, a, RunInput{SessionID: sess.ID, Selection: sel}, false); err != nil {
		t.Fatal(err)
	}
	if hs, _ := ps.ListHosts(ctx); len(hs) != res.Counts["hosts"] {
		t.Fatalf("stored %d hosts, want %d", len(hs), res.Counts["hosts"])
	}
	entries, err := al.Find(ctx, audit.ListOptions{ActionPrefix: "npm_import."})
	if err != nil || len(entries) != 1 || entries[0].Action != "npm_import.completed" {
		t.Fatalf("audit: %v %+v", err, entries)
	}
	if _, ok := svc.Current(); ok {
		t.Fatal("session still there after the import")
	}
	if _, err := svc.Run(ctx, a, RunInput{SessionID: sess.ID, Selection: sel}, false); !errors.Is(err, ErrNoSession) {
		t.Fatalf("second run: %v", err)
	}

	if _, err := svc.OpenPath(ctx, a, "../x"); !errors.Is(err, ErrPathUnavailable) {
		t.Fatalf("OpenPath(../x): %v", err)
	}
}

func TestNewKeepsImportPathInWorkDir(t *testing.T) {
	work := filepath.Join(t.TempDir(), "import")
	npm := filepath.Join(work, "npm")
	if err := os.MkdirAll(npm, 0o700); err != nil {
		t.Fatal(err)
	}
	New(Deps{WorkDir: work, ImportPath: npm})
	if _, err := os.Stat(npm); err != nil {
		t.Fatalf("NPM data inside the work dir was removed: %v", err)
	}
}
