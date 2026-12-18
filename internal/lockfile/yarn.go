package lockfile

import (
	"bytes"
	"strings"

	"go.yaml.in/yaml/v3"
)

func isYarnBerry(data []byte) bool {
	return bytes.HasPrefix(data, []byte("__metadata:")) || bytes.Contains(data, []byte("\n__metadata:"))
}

func parseYarn(data []byte) ([]Package, error) {
	if isYarnBerry(data) {
		return parseYarnBerry(data)
	}
	return parseYarnClassic(data), nil
}

func parseYarnBerry(data []byte) ([]Package, error) {
	var entries map[string]struct {
		Version    string `yaml:"version"`
		Resolution string `yaml:"resolution"`
	}
	if err := yaml.Unmarshal(data, &entries); err != nil {
		return nil, fail("yarn", "invalid YAML")
	}
	var out []Package
	for key, e := range entries {
		if key == "__metadata" {
			continue
		}
		name, rest, ok := splitNameAtVersion(e.Resolution)
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(rest, "npm:"):
			// "<name>@npm:<version>" or an alias "<alias>@npm:<real>@<version>"
			if real, _, ok := splitNameAtVersion(rest[len("npm:"):]); ok {
				name = real
			}
		case strings.HasPrefix(rest, "patch:"):
			// "<name>@patch:<name>@npm%3A<version>#..." counts as the npm package
			if !strings.Contains(rest, "@npm%3A") && !strings.Contains(rest, "@npm:") {
				continue
			}
		default:
			continue
		}
		if validNpmVersion(e.Version) {
			out = append(out, Package{Ecosystem: NPM, Name: name, Version: e.Version})
		}
	}
	return out, nil
}

var yarnSkipRanges = []string{"file:", "link:", "workspace:", "portal:", "git", "github:", "http"}

func parseYarnClassic(data []byte) []Package {
	var out []Package
	name := "" // empty = current entry skipped
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r", ""), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] != ' ' {
			name = ""
			if !strings.HasSuffix(line, ":") {
				continue
			}
			first, _, _ := strings.Cut(strings.TrimSuffix(line, ":"), ", ")
			name = yarnPackageName(strings.Trim(first, `"`))
			continue
		}
		if v, ok := strings.CutPrefix(line, `  version "`); ok && name != "" {
			v = strings.TrimSuffix(v, `"`)
			if validNpmVersion(v) {
				out = append(out, Package{Ecosystem: NPM, Name: name, Version: v})
			}
		}
	}
	return out
}

// yarnPackageName returns the registry package name of a descriptor "<name>@<range>", or "" for
// non-registry ranges.
func yarnPackageName(desc string) string {
	name, rng, ok := splitNameAtVersion(desc)
	if !ok {
		return ""
	}
	if rest, isAlias := strings.CutPrefix(rng, "npm:"); isAlias {
		if real, _, ok := splitNameAtVersion(rest); ok {
			return real
		}
		return name
	}
	for _, p := range yarnSkipRanges {
		if strings.HasPrefix(rng, p) {
			return ""
		}
	}
	if strings.Contains(rng, "/") { // GitHub shorthand "owner/repo"
		return ""
	}
	return name
}
