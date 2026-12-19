package fleet

import (
	"slices"
	"testing"
)

func TestListsForPath(t *testing.T) {
	if got := ListsForPath("/api/v1/hosts/abc/enable"); !slices.Contains(got, "list-hosts") || !slices.IsSorted(got) {
		t.Fatalf("hosts: %v", got)
	}
	for _, p := range []string{"/api/v1/settings/analytics", "/api/v1/hostsx", "/"} {
		if got := ListsForPath(p); got != nil {
			t.Fatalf("%s: %v, want nil", p, got)
		}
	}
	if got := ListsForPath("/api/v1/config/import"); len(got) != len(cachedOpIDs) {
		t.Fatalf("config import: %d ops, want %d", len(got), len(cachedOpIDs))
	}
	if got := ListsForPath("/api/hooks/git/abc"); !slices.Equal(got, []string{"list-builds"}) {
		t.Fatalf("webhook: %v", got)
	}
}

func TestPushLink(t *testing.T) {
	for _, c := range []struct{ path, want string }{
		{"/certificates/c1", "/i/i1/certificates/c1"},
		{"/security?target=site:s1", "/security?target=site:s1&instance=i1"},
		{"/settings#crowdsec", "/settings?instance=i1#crowdsec"},
		{"", "/fleet"},
	} {
		if got := pushLink("i1", c.path); got != c.want {
			t.Fatalf("%q: %q, want %q", c.path, got, c.want)
		}
	}
}
