package lockfile

import (
	"bytes"
	"errors"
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
	return parseYarnClassic(data)
}

func parseYarnBerry(data []byte) ([]Package, error) {
	root, err := yamlRoot("yarn", data)
	if err != nil {
		return nil, err
	}
	var out []Package
	err = eachPair(root, func(key string, e *yaml.Node) error {
		if key == "__metadata" {
			return nil
		}
		var version, resolution string
		if err := eachPair(e, func(k string, v *yaml.Node) error {
			switch k {
			case "version":
				version = scalar(v)
			case "resolution":
				resolution = scalar(v)
			}
			return nil
		}); err != nil {
			return err
		}
		name, rest, ok := splitNameAtVersion(resolution)
		if !ok {
			return nil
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
				return nil
			}
		default:
			return nil
		}
		if validNpmVersion(version) {
			out = append(out, Package{Ecosystem: NPM, Name: name, Version: version})
			if len(out) > MaxPackages {
				return ErrTooManyPackages
			}
		}
		return nil
	})
	if errors.Is(err, ErrTooManyPackages) {
		return nil, err
	}
	if err != nil {
		return nil, fail("yarn", "%s", err.Error())
	}
	return out, nil
}

// yarnSkipRanges are the non-registry range prefixes; a dist tag may start with "git" ("github-tag"), so git specs
// are matched by "git+", "git:" and "git@" only.
var yarnSkipRanges = []string{"file:", "link:", "workspace:", "portal:", "git+", "git:", "git@", "github:", "http"}

// parseYarnClassic walks the lines in place (no copy of the file).
func parseYarnClassic(data []byte) ([]Package, error) {
	var out []Package
	name := "" // empty = current entry skipped
	for rest := data; len(rest) > 0; {
		lineB := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			lineB, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		lineB = bytes.TrimSuffix(lineB, []byte("\r"))
		if len(lineB) == 0 || lineB[0] == '#' {
			continue
		}
		line := string(lineB)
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
				if len(out) > MaxPackages {
					return nil, ErrTooManyPackages
				}
			}
		}
	}
	return out, nil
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
