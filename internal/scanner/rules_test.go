package scanner

import (
	"errors"
	"strconv"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

func TestEffectiveOverrides(t *testing.T) {
	local := DefaultSettings()
	local.AllowCIDRs = []string{"198.51.100.0/24"}
	fleet := DefaultSettings().Rules()
	fleet.Threshold = 9

	eff := effective(local, &fleet, []string{RuleDefaultServer})
	if eff.Threshold != 9 || eff.DefaultServer.Enabled {
		t.Fatalf("with fleet rules: threshold %d, default_server %v", eff.Threshold, eff.DefaultServer.Enabled)
	}
	if len(eff.AllowCIDRs) != 1 || !eff.NeverBlockPrivate {
		t.Fatalf("local allow fields lost: %+v", eff)
	}

	eff = effective(local, nil, []string{RuleDefaultServer})
	if eff.Threshold != 5 || !eff.DefaultServer.Enabled {
		t.Fatalf("without fleet rules: threshold %d, default_server %v", eff.Threshold, eff.DefaultServer.Enabled)
	}
}

func TestNormalizeRules(t *testing.T) {
	var ve *hosts.ValidationError

	r := DefaultSettings().Rules()
	r.HostSweep.Hosts = 2
	if err := r.Normalize(); !errors.As(err, &ve) || ve.Field != "host_sweep.hosts" {
		t.Fatalf("hosts 2 = %v", err)
	}

	r = DefaultSettings().Rules()
	r.UserAgents.Custom = []UAEntry{{Pattern: "Foo"}}
	if err := r.Normalize(); err != nil || r.UserAgents.Custom[0].Pattern != "foo" {
		t.Fatalf("Foo = %v %+v", err, r.UserAgents.Custom)
	}

	r = DefaultSettings().Rules()
	r.UserAgents.Custom = []UAEntry{{Pattern: `a"b`}}
	if err := r.Normalize(); err == nil {
		t.Fatal(`a"b accepted`)
	}

	r = DefaultSettings().Rules()
	for i := range 101 {
		r.UserAgents.Custom = append(r.UserAgents.Custom, UAEntry{Pattern: "agent" + strconv.Itoa(i)})
	}
	if err := r.Normalize(); err == nil {
		t.Fatal("101 custom entries accepted")
	}
}
