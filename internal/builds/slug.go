package builds

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const maxSlugLen = 40

// PreviewSlug turns a branch name into a preview slug (Ruling 17): lowercased, runs of characters outside
// [a-z0-9] become "-", trimmed of "-", cut to 40 characters (trailing "-" removed), empty → "branch". When
// taken reports the slug as used by another branch of the same source, "-<first 6 hex of sha256(branch)>" is
// appended (at most 47 characters, still one DNS label). The result depends only on branch and taken, so the
// same input gives the same slug.
func PreviewSlug(branch string, taken func(string) bool) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(branch) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
			continue
		}
		if !dash {
			b.WriteByte('-')
			dash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > maxSlugLen {
		slug = strings.TrimRight(slug[:maxSlugLen], "-")
	}
	if slug == "" {
		slug = "branch"
	}
	if taken == nil || !taken(slug) {
		return slug
	}
	sum := sha256.Sum256([]byte(branch))
	return slug + "-" + hex.EncodeToString(sum[:])[:6]
}
