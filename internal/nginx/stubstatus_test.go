package nginx

import (
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

func TestStubStatusRender(t *testing.T) {
	st := hosts.State{Hosts: []hosts.Host{proxyHost(idA, "10.0.0.5")}}
	o := opts()
	conf := string(mustRender(t, st, o)["nginx.conf"])
	if strings.Contains(conf, "stub_status") {
		t.Errorf("status server without StubStatusSocket:\n%s", conf)
	}
	o.StubStatusSocket = StubStatusSocket(o.RunDir)
	conf = string(mustRender(t, st, o)["nginx.conf"])
	mustContain(t, "nginx.conf", conf, "listen unix:/tmp/npme/nginx/status.sock;", "stub_status;", "location = /status {")
	if i, j := strings.Index(conf, "stub_status"), strings.Index(conf, "include /data/nginx/gens/1/http/*.conf;"); i < 0 || j < i {
		t.Errorf("the status server must be inside http{} before the host include:\n%s", conf)
	}
	o.StubStatusSocket = "relative/status.sock"
	if err := o.Validate(); err == nil {
		t.Error("a relative StubStatusSocket is valid")
	}
}

func TestParseStubStatus(t *testing.T) {
	page := "Active connections: 291 \nserver accepts handled requests\n 16630948 16630948 31070465 \nReading: 6 Writing: 179 Waiting: 106 \n"
	active, reqs, err := ParseStubStatus(page)
	if err != nil || active != 291 || reqs != 31070465 {
		t.Fatalf("parse: %d %d %v", active, reqs, err)
	}
	if _, _, err := ParseStubStatus("<html>nope</html>"); err == nil {
		t.Fatal("garbage parsed")
	}
}
