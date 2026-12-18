package builds

import (
	"regexp"
	"sort"
	"strings"
)

// minScrubSecret is the shortest secret value that is replaced; shorter values would damage ordinary text.
const minScrubSecret = 6

// Fixed patterns of Ruling 22: npme tokens, userinfo in URLs, GitHub and GitLab tokens, private key headers.
var (
	reNpmeToken  = regexp.MustCompile(`npme_[A-Za-z0-9]+_[A-Za-z0-9_-]+`)
	reURLUser    = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/\s@]+@`)
	reGitHub     = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`)
	reGitHubPAT  = regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`)
	reGitLab     = regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20,}`)
	rePrivateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
)

// Scrubber replaces secrets in build output and error texts with "***": the values it was built with (at least
// 6 characters) and the fixed patterns above. A nil Scrubber applies the patterns only. It is safe for concurrent use.
type Scrubber struct {
	secrets *strings.Replacer
	longest int // the longest secret value
}

// NewScrubber returns a Scrubber for the given secret values; values shorter than 6 characters are ignored.
func NewScrubber(secrets ...string) *Scrubber {
	var list []string
	seen := map[string]bool{}
	for _, v := range secrets {
		if len(v) >= minScrubSecret && !seen[v] {
			seen[v] = true
			list = append(list, v)
		}
	}
	s := &Scrubber{}
	if len(list) > 0 {
		sort.Slice(list, func(i, j int) bool { return len(list[i]) > len(list[j]) })
		pairs := make([]string, 0, 2*len(list))
		for _, v := range list {
			pairs = append(pairs, v, "***")
		}
		s.secrets = strings.NewReplacer(pairs...)
		s.longest = len(list[0])
	}
	return s
}

// margin is how many bytes past a cut a line must be kept so that a secret (or a pattern match) across the cut is
// still found: the longest secret, at least 1 KiB.
func (s *Scrubber) margin() int {
	if s != nil && s.longest > 1<<10 {
		return s.longest
	}
	return 1 << 10
}

// Scrub returns text with every known secret and secret-looking pattern replaced by "***".
func (s *Scrubber) Scrub(text string) string {
	if s != nil && s.secrets != nil {
		text = s.secrets.Replace(text)
	}
	text = reURLUser.ReplaceAllString(text, "${1}***@")
	text = reNpmeToken.ReplaceAllString(text, "***")
	text = reGitHub.ReplaceAllString(text, "***")
	text = reGitHubPAT.ReplaceAllString(text, "***")
	text = reGitLab.ReplaceAllString(text, "***")
	return rePrivateKey.ReplaceAllString(text, "***")
}
