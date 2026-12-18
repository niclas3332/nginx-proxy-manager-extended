package lockfile

import (
	"regexp"
	"strings"
)

var (
	npmVersionRe      = regexp.MustCompile(`^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?$`)
	composerVersionRe = regexp.MustCompile(`^v?\d+(?:\.\d+){0,3}(?:[-.]?[A-Za-z]+\.?\d*)?$`)
)

func validNpmVersion(v string) bool { return npmVersionRe.MatchString(v) }

func validComposerVersion(v string) bool {
	if strings.HasPrefix(v, "dev-") || strings.HasSuffix(v, "-dev") {
		return false
	}
	return composerVersionRe.MatchString(v)
}

// CompareVersions compares two versions: a leading v/V is dropped, build metadata (+...) is ignored,
// numeric dot parts are compared (missing = 0) and a pre-release (after the first "-", or letters
// glued to a number like "1.0.0beta1") sorts before the release. Pre-release identifiers are
// compared dot-wise (numeric < alphanumeric, case-insensitive).
func CompareVersions(a, b string) int {
	ac, ap := splitVersion(a)
	bc, bp := splitVersion(b)
	n := max(len(ac), len(bc))
	for i := 0; i < n; i++ {
		var x, y string
		if i < len(ac) {
			x = ac[i]
		}
		if i < len(bc) {
			y = bc[i]
		}
		if c := cmpNumeric(x, y); c != 0 {
			return c
		}
	}
	switch {
	case ap == "" && bp == "":
		return 0
	case ap == "":
		return 1
	case bp == "":
		return -1
	}
	as, bs := strings.Split(ap, "."), strings.Split(bp, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		if c := cmpIdent(as[i], bs[i]); c != 0 {
			return c
		}
	}
	return cmpInt(len(as), len(bs))
}

// splitVersion returns the numeric core parts and the pre-release text.
func splitVersion(v string) ([]string, string) {
	v = strings.TrimLeft(v, "vV")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	end := len(v)
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < '0' || c > '9') && c != '.' {
			end = i
			break
		}
	}
	core := strings.Trim(v[:end], ".")
	pre := strings.TrimLeft(v[end:], "-._")
	var parts []string
	if core != "" {
		parts = strings.Split(core, ".")
	}
	return parts, strings.ToLower(pre)
}

func isNum(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// cmpNumeric compares decimal strings of any length; an empty string is 0, a non-numeric part counts as 0.
func cmpNumeric(a, b string) int {
	if !isNum(a) {
		a = ""
	}
	if !isNum(b) {
		b = ""
	}
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if c := cmpInt(len(a), len(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

func cmpIdent(a, b string) int {
	an, bn := isNum(a), isNum(b)
	switch {
	case an && bn:
		return cmpNumeric(a, b)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
