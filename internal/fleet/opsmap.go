package fleet

import (
	"slices"
	"strings"
)

// cachedOpIDs are the operations whose answers the controller caches (spec §7.1). Task 2 replaces this list with
// CachedOps.
var cachedOpIDs = []string{
	"get-security-overview", "list-access-lists", "list-apps", "list-builds", "list-certificates",
	"list-dns-credentials", "list-error-incidents", "list-git-sources", "list-hosts", "list-networks",
	"list-notification-channels", "list-notification-rules", "list-proxy-profiles", "list-scanner-blocks",
	"list-sites", "list-status-pages", "list-uptime-monitors",
}

// opsPrefixes maps path prefixes to the cached lists a successful write below them changes. A prefix ending in "/"
// matches every path that starts with it; any other prefix matches itself and the paths below it ("<prefix>/…").
var opsPrefixes = []struct {
	prefix string
	ops    []string // nil = every cached operation
}{
	{"/api/v1/hosts", []string{"list-hosts", "list-uptime-monitors"}},
	{"/api/v1/certificates", []string{"list-certificates"}},
	{"/api/v1/dns-credentials", []string{"list-dns-credentials", "list-certificates"}},
	{"/api/v1/access-lists", []string{"list-access-lists"}},
	{"/api/v1/networks", []string{"list-networks"}},
	{"/api/v1/proxy-profiles", []string{"list-proxy-profiles"}},
	{"/api/v1/sites", []string{"list-sites", "list-builds", "get-security-overview"}},
	{"/api/v1/site-uploads", []string{"list-sites", "list-builds", "get-security-overview"}},
	{"/api/v1/apps", []string{"list-apps", "list-builds", "get-security-overview"}},
	{"/api/v1/app-uploads", []string{"list-apps", "list-builds", "get-security-overview"}},
	{"/api/v1/git-sources", []string{"list-git-sources", "list-builds"}},
	{"/api/v1/builds", []string{"list-builds"}},
	{"/api/v1/uptime", []string{"list-uptime-monitors"}},
	{"/api/v1/status-pages", []string{"list-status-pages"}},
	{"/api/v1/notifications", []string{"list-notification-channels", "list-notification-rules"}},
	{"/api/v1/scanner", []string{"list-scanner-blocks"}},
	{"/api/v1/errors", []string{"list-error-incidents"}},
	{"/api/v1/security", []string{"get-security-overview"}},
	{"/api/deploy", []string{"list-sites", "list-apps", "list-builds"}},
	{"/api/hooks/git/", []string{"list-builds"}},
	{"/api/v1/config/import", nil},
	{"/api/v1/import/", nil},
	{"/api/v1/backups/restore", nil},
}

// ListsForPath returns the cached operation IDs a successful write on path changes (sorted, unique; the longest
// matching prefix wins), nil when the path changes no cached list.
func ListsForPath(path string) []string {
	best := -1
	for i, p := range opsPrefixes {
		match := path == p.prefix || strings.HasPrefix(path, p.prefix+"/")
		if strings.HasSuffix(p.prefix, "/") {
			match = strings.HasPrefix(path, p.prefix)
		}
		if match && (best < 0 || len(p.prefix) > len(opsPrefixes[best].prefix)) {
			best = i
		}
	}
	if best < 0 {
		return nil
	}
	ops := opsPrefixes[best].ops
	if ops == nil {
		ops = cachedOpIDs
	}
	out := slices.Clone(ops)
	slices.Sort(out)
	return slices.Compact(out)
}
