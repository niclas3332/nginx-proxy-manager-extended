package authz

import (
	"reflect"
	"testing"
)

func TestCan(t *testing.T) {
	p := Principal{Kind: PrincipalToken, Grants: []Grant{{ScopeSitesDeploy, KindSite, "shop"}}}
	if !p.Can(ScopeSitesDeploy, KindSite, "shop") {
		t.Error("shop deploy should be allowed")
	}
	if p.Can(ScopeSitesDeploy, KindSite, "blog") {
		t.Error("blog deploy should be denied")
	}
	if p.Can(ScopeSitesRead, KindSite, "shop") {
		t.Error("shop read should be denied")
	}

	all := Principal{Kind: PrincipalToken, Grants: []Grant{{ScopeAnalyticsRead, KindAll, ""}}}
	if !all.Can(ScopeAnalyticsRead, KindHost, "x") || !all.Can(ScopeAnalyticsRead, KindSite, "y") {
		t.Error("wildcard kind grant should allow any kind and id")
	}
}

func TestFilterIDs(t *testing.T) {
	p := Principal{Kind: PrincipalToken, Grants: []Grant{{ScopeSitesRead, KindSite, "shop"}}}
	got := p.FilterIDs(ScopeSitesRead, KindSite, []string{"shop", "blog"})
	if !reflect.DeepEqual(got, []string{"shop"}) {
		t.Errorf("got %v", got)
	}
}

func TestPresetsSensitivity(t *testing.T) {
	byID := map[string]Preset{}
	for _, p := range Presets {
		byID[p.ID] = p
	}
	for _, g := range byID["ai-agent"].Grants {
		if IsSensitive(g.Scope) {
			t.Errorf("ai-agent contains sensitive scope %s", g.Scope)
		}
	}
	have := map[Scope]bool{}
	for _, g := range byID["full-admin"].Grants {
		have[g.Scope] = true
	}
	for _, s := range AllScopes {
		if !have[s] {
			t.Errorf("full-admin misses %s", s)
		}
	}
}

func TestCovers(t *testing.T) {
	cases := []struct {
		name string
		own  Grant
		req  Grant
		want bool
	}{
		{"specific vs kind wildcard", Grant{ScopeSitesRead, KindSite, "shop"}, Grant{ScopeSitesRead, KindSite, "*"}, false},
		{"kind wildcard vs all kinds", Grant{ScopeSitesRead, KindSite, "*"}, Grant{ScopeSitesRead, KindAll, "*"}, false},
		{"kind wildcard vs specific", Grant{ScopeSitesRead, KindSite, "*"}, Grant{ScopeSitesRead, KindSite, "shop"}, true},
		{"all vs anything", Grant{ScopeSitesRead, KindAll, "*"}, Grant{ScopeSitesRead, KindApp, "x"}, true},
		{"other kind", Grant{ScopeSitesRead, KindSite, "shop"}, Grant{ScopeSitesRead, KindApp, "shop"}, false},
		{"sensitive scope not owned", Grant{ScopeSitesDeploy, KindAll, "*"}, Grant{ScopeTokensWrite, KindAll, "*"}, false},
	}
	for _, c := range cases {
		p := Principal{Grants: []Grant{c.own}}
		if got := p.Covers(c.req); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestGlobalScopes(t *testing.T) {
	got := GlobalScopes(SessionPrincipal("u1", "alice"))
	if len(got) != len(AllScopes) {
		t.Fatalf("session: %d scopes, want %d", len(got), len(AllScopes))
	}
	tok := Principal{Kind: PrincipalToken, Grants: []Grant{
		{ScopeHostsRead, KindHost, "x"}, {ScopeSitesRead, KindSite, "*"},
		{ScopeUptimeRead, KindAll, "*"}, {ScopeUptimeRead, KindAll, "*"},
	}}
	if got := GlobalScopes(tok); !reflect.DeepEqual(got, []Scope{ScopeUptimeRead}) {
		t.Fatalf("token: %v", got)
	}
}
