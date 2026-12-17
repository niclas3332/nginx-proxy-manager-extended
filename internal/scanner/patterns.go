// Package scanner finds addresses that probe for well-known weak paths and blocks them.
package scanner

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Builtin is the built-in pattern list. It leaves out /wp-content/* and /wp-includes/*: a WordPress
// site with a missing theme file would get its visitors blocked.
var Builtin = []string{
	"/wp-login.php", "/xmlrpc.php", "/wp-config.php", "/config.php", "/phpinfo.php", "/info.php",
	"/server-status", "/.ds_store", "/.htaccess", "/.htpasswd", "/web.config", "/hnap1",
	"/boaform/admin/formlogin", "/owa/auth/logon.aspx", "/autodiscover/autodiscover.xml",
	"/sftp-config.json", "/actuator/env", "/solr/admin/info/system",
	"/.env*", "/.git/*", "/.svn/*", "/.hg/*", "/.aws/*", "/.ssh/*", "/.vscode/*", "/wp-admin/*",
	"/phpmyadmin*", "/pma/*", "/myadmin/*", "/adminer*", "/cgi-bin/*", "/vendor/phpunit/*",
	"*/.env", "*/.git/config", "*/wp-login.php", "*/xmlrpc.php", "*/phpinfo.php", "*.sql", "*/.ds_store",
}

// ValidatePattern checks the pattern syntax: lowercase, starts with / or *, * only as the first
// and/or last character, 2–200 characters, no spaces or control characters.
// /a matches exactly, /a* by prefix, *a by suffix and *a* anywhere in the path.
func ValidatePattern(p string) error {
	if n := utf8.RuneCountInString(p); n < 2 || n > 200 {
		return errors.New("must be 2 to 200 characters long")
	}
	if p[0] != '/' && p[0] != '*' {
		return errors.New("must start with / or *")
	}
	if p != strings.ToLower(p) {
		return errors.New("must be lowercase")
	}
	for _, r := range p {
		if r == utf8.RuneError || unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("must not contain spaces or control characters")
		}
	}
	body := strings.TrimSuffix(strings.TrimPrefix(p, "*"), "*")
	if strings.Contains(body, "*") {
		return errors.New("* is only allowed as the first or last character")
	}
	if body == "" {
		return errors.New("must contain at least one character besides *")
	}
	return nil
}

// matcher matches a lowercased path against compiled patterns. Each slice keeps the list order.
type matcher struct {
	exact    map[string]struct{}
	prefixes []part
	suffixes []part
	contains []part
}

// part is a pattern and the text it compares (the pattern without its * characters).
type part struct{ text, pattern string }

// compile builds a matcher from validated patterns.
func compile(patterns []string) *matcher {
	m := &matcher{exact: make(map[string]struct{})}
	for _, p := range patterns {
		lead, trail := strings.HasPrefix(p, "*"), strings.HasSuffix(p, "*")
		pt := part{text: strings.TrimSuffix(strings.TrimPrefix(p, "*"), "*"), pattern: p}
		switch {
		case lead && trail:
			m.contains = append(m.contains, pt)
		case lead:
			m.suffixes = append(m.suffixes, pt)
		case trail:
			m.prefixes = append(m.prefixes, pt)
		default:
			m.exact[p] = struct{}{}
		}
	}
	return m
}

// match reports the first pattern that matches path (lowercased by the caller). Classes are tried in
// the order exact → prefix → suffix → contains, inside a class in list order.
func (m *matcher) match(path string) (pattern string, ok bool) {
	if _, ok := m.exact[path]; ok {
		return path, true
	}
	for _, pt := range m.prefixes {
		if strings.HasPrefix(path, pt.text) {
			return pt.pattern, true
		}
	}
	for _, pt := range m.suffixes {
		if strings.HasSuffix(path, pt.text) {
			return pt.pattern, true
		}
	}
	for _, pt := range m.contains {
		if strings.Contains(path, pt.text) {
			return pt.pattern, true
		}
	}
	return "", false
}
