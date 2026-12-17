// Package gitsrc reads Git repositories for git deploys: repository URLs, deploy keys,
// SSH host keys and webhook checks.
package gitsrc

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	maxURLLen  = 1024
	maxPathLen = 512
	field      = "repo_url"
)

var (
	// hostRe matches DNS names (lowercase ASCII after IDNA conversion). Underscores are allowed inside labels.
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*$`)
	// numericRe matches names of only digits and dots that are not full IP literals (inet_aton shorthands).
	numericRe = regexp.MustCompile(`^[0-9.]+$`)
	userRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// RepoURL is a checked repository URL. Port 0 means the default port of the scheme.
// Relative marks an scp-like URL whose path has no leading slash (git@host:path): the path is sent
// without the "/" so plain OpenSSH hosts resolve it relative to the user's home, as git does.
type RepoURL struct {
	Raw, Scheme, User, Host, Path string // Scheme "https"|"http"|"ssh"|"file"; Path starts with "/"
	Port                          int
	Relative                      bool
}

func invalid(reason string) error { return &hosts.ValidationError{Field: field, Reason: reason} }

// ParseURL checks a repository URL (Ruling 2): https://host[:port]/path, http://host[:port]/path,
// ssh://user@host[:port]/path and scp-like user@host:path. file:// only with allowFile (tests).
// Errors are *hosts.ValidationError{Field: "repo_url"}.
func ParseURL(raw string, allowFile bool) (RepoURL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return RepoURL{}, invalid("is required")
	}
	if len(raw) > maxURLLen {
		return RepoURL{}, invalid("must be at most 1024 bytes")
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return RepoURL{}, invalid("must not contain spaces or control characters")
		}
	}
	var (
		u   RepoURL
		err error
	)
	if strings.Contains(raw, "://") {
		u, err = parseStd(raw, allowFile)
	} else {
		u, err = parseSCP(raw)
	}
	if err != nil {
		return RepoURL{}, err
	}
	u.Raw = raw
	return u, nil
}

func parseStd(raw string, allowFile bool) (RepoURL, error) {
	p, err := url.Parse(raw)
	if err != nil {
		return RepoURL{}, invalid("is not a valid URL")
	}
	scheme := strings.ToLower(p.Scheme)
	if p.RawQuery != "" || p.ForceQuery || p.Fragment != "" || p.Opaque != "" {
		return RepoURL{}, invalid("must not contain a query or fragment")
	}
	u := RepoURL{Scheme: scheme}
	switch scheme {
	case "https", "http":
		if p.User != nil {
			return RepoURL{}, invalid("must not contain a user name or password; put the token into the token field")
		}
	case "ssh":
		if p.User == nil || p.User.Username() == "" {
			return RepoURL{}, invalid("an SSH URL needs a user, e.g. ssh://git@host/path")
		}
		if _, has := p.User.Password(); has {
			return RepoURL{}, invalid("must not contain a password")
		}
		if !userRe.MatchString(p.User.Username()) {
			return RepoURL{}, invalid("the SSH user name is not valid")
		}
		u.User = p.User.Username()
	case "file":
		if !allowFile {
			return RepoURL{}, invalid("file URLs are not allowed")
		}
		if p.User != nil || p.Host != "" {
			return RepoURL{}, invalid("a file URL has no host")
		}
		if err := checkPath(p.Path); err != nil {
			return RepoURL{}, err
		}
		u.Path = p.Path
		return u, nil
	default:
		return RepoURL{}, invalid("must start with https://, http:// or ssh://, or have the form user@host:path")
	}
	host, err := checkHost(p.Hostname())
	if err != nil {
		return RepoURL{}, err
	}
	u.Host = host
	if ps := p.Port(); ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 {
			return RepoURL{}, invalid("the port must be 1-65535")
		}
		u.Port = n
	} else if strings.HasSuffix(p.Host, ":") {
		return RepoURL{}, invalid("the port must be 1-65535")
	}
	if err := checkPath(p.Path); err != nil {
		return RepoURL{}, err
	}
	u.Path = p.Path
	return u, nil
}

// parseSCP parses user@host:path (git's scp-like syntax; no port). An IPv6 host is written in brackets.
func parseSCP(raw string) (RepoURL, error) {
	const form = "must start with https://, http:// or ssh://, or have the form user@host:path"
	user, rest, ok := strings.Cut(raw, "@")
	if !ok {
		return RepoURL{}, invalid(form)
	}
	if !userRe.MatchString(user) {
		return RepoURL{}, invalid("an SSH URL needs a valid user, e.g. git@host:path")
	}
	var host, path string
	if strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "]:")
		if end < 0 {
			return RepoURL{}, invalid(form)
		}
		host, path = rest[1:end], rest[end+2:]
		if a, err := netip.ParseAddr(host); err != nil || !a.Is6() {
			return RepoURL{}, invalid("brackets are only allowed around an IPv6 address")
		}
	} else {
		host, path, ok = strings.Cut(rest, ":")
		if !ok {
			return RepoURL{}, invalid(form)
		}
	}
	h, err := checkHost(host)
	if err != nil {
		return RepoURL{}, err
	}
	if path == "" {
		return RepoURL{}, invalid("the repository path is missing")
	}
	rel := !strings.HasPrefix(path, "/")
	if rel {
		path = "/" + path
	}
	if err := checkPath(path); err != nil {
		return RepoURL{}, err
	}
	return RepoURL{Scheme: "ssh", User: user, Host: h, Path: path, Relative: rel}, nil
}

func checkHost(s string) (string, error) {
	s = strings.ToLower(s)
	if s == "" {
		return "", invalid("the host is missing")
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", invalid("IP address zones are not allowed")
		}
		return a.String(), nil
	}
	for _, r := range s {
		if r > unicode.MaxASCII {
			ascii, err := idna.Lookup.ToASCII(s)
			if err != nil {
				return "", invalid("the host is not a valid host name or IP address")
			}
			s = strings.ToLower(ascii)
			break
		}
	}
	if numericRe.MatchString(s) || len(s) > 253 || !hostRe.MatchString(s) {
		return "", invalid("the host is not a valid host name or IP address")
	}
	return s, nil
}

// checkPath: 1–512 bytes after the leading slash, no whitespace or control characters.
func checkPath(p string) error {
	rest := strings.TrimPrefix(p, "/")
	if !strings.HasPrefix(p, "/") || rest == "" {
		return invalid("the repository path is missing")
	}
	if len(rest) > maxPathLen {
		return invalid("the repository path must be at most 512 bytes")
	}
	for _, r := range rest {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return invalid("the repository path must not contain spaces or control characters")
		}
	}
	return nil
}

// String returns the normalized URL. A Relative URL keeps the scp-like form user@host:path; an
// scp-like URL with an absolute path becomes ssh://user@host/path.
func (u RepoURL) String() string {
	if u.Scheme == "file" {
		return (&url.URL{Scheme: "file", Path: u.Path}).String()
	}
	if u.Relative {
		host := u.Host
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return u.User + "@" + host + ":" + strings.TrimPrefix(u.Path, "/")
	}
	host := u.Host
	if u.Port != 0 {
		host = net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	v := url.URL{Scheme: u.Scheme, Host: host, Path: u.Path}
	if u.User != "" {
		v.User = url.User(u.User)
	}
	return v.String()
}
