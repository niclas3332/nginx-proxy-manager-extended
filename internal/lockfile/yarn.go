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

func parseYarn(data, manifest []byte) ([]Package, string, error) {
	if isYarnBerry(data) {
		return parseYarnBerry(data, manifest)
	}
	return parseYarnClassic(data, manifest)
}

// berryDescriptor is the lookup key of a dependency "name: range" of a berry entry.
func berryDescriptor(name, rng string) string {
	if !strings.Contains(rng, ":") {
		rng = "npm:" + rng
	}
	return name + "@" + rng
}

// yarnMarkDev marks dev packages once the graph is built; roots are descriptors.
func yarnMarkDev(pkgs []Package, nodes []devNode, idx map[string]int, prod, dev []string) string {
	lookup := func(ds []string) []int {
		var out []int
		for _, d := range ds {
			if i, ok := idx[d]; ok {
				out = append(out, i)
			}
		}
		return out
	}
	resolve := func(_ int, dep string) (int, bool) { i, ok := idx[dep]; return i, ok }
	if !markDev(pkgs, nodes, resolve, lookup(prod), lookup(dev)) {
		return noteDevTooLarge
	}
	return ""
}

func parseYarnBerry(data, manifest []byte) ([]Package, string, error) {
	root, err := yamlRoot("yarn", data)
	if err != nil {
		return nil, "", err
	}
	var out []Package
	var nodes []devNode
	idx := map[string]int{}
	var rootDeps []string // dependency descriptors of the root workspace entry, with their names
	var rootNames []string
	var otherWS []string // dependencies of the other workspaces: prod roots
	err = eachPair(root, func(key string, e *yaml.Node) error {
		if key == "__metadata" {
			return nil
		}
		var version, resolution string
		var deps, depNames []string
		if err := eachPair(e, func(k string, v *yaml.Node) error {
			switch k {
			case "version":
				version = scalar(v)
			case "resolution":
				resolution = scalar(v)
			case "dependencies", "optionalDependencies", "peerDependencies":
				return eachPair(v, func(n string, r *yaml.Node) error {
					deps = append(deps, berryDescriptor(n, scalar(r)))
					depNames = append(depNames, n)
					return nil
				})
			}
			return nil
		}); err != nil {
			return err
		}
		node := devNode{pkg: -1, deps: deps}
		if name, rest, ok := splitNameAtVersion(resolution); ok {
			switch {
			case strings.HasSuffix(resolution, "@workspace:."):
				rootDeps, rootNames = append(rootDeps, deps...), append(rootNames, depNames...)
			case strings.HasPrefix(rest, "workspace:"):
				otherWS = append(otherWS, deps...)
			case strings.HasPrefix(rest, "npm:"):
				// "<name>@npm:<version>" or an alias "<alias>@npm:<real>@<version>"
				if real, _, ok := splitNameAtVersion(rest[len("npm:"):]); ok {
					name = real
				}
				if validNpmVersion(version) {
					node.pkg = len(out)
					out = append(out, Package{Ecosystem: NPM, Name: name, Version: version})
				}
			case strings.HasPrefix(rest, "patch:"):
				// "<name>@patch:<name>@npm%3A<version>#..." counts as the npm package
				if (strings.Contains(rest, "@npm%3A") || strings.Contains(rest, "@npm:")) && validNpmVersion(version) {
					node.pkg = len(out)
					out = append(out, Package{Ecosystem: NPM, Name: name, Version: version})
				}
			}
		}
		if len(out) > MaxPackages {
			return ErrTooManyPackages
		}
		for _, d := range strings.Split(key, ", ") {
			idx[strings.Trim(d, `"`)] = len(nodes)
		}
		nodes = append(nodes, node)
		return nil
	})
	if errors.Is(err, ErrTooManyPackages) {
		return nil, "", err
	}
	if err != nil {
		return nil, "", fail("yarn", "%s", err.Error())
	}
	if manifest == nil {
		return out, noteDevNoManif, nil
	}
	m, ok := parseManifest(manifest)
	if !ok {
		return out, noteDevBadManif, nil
	}
	prod := append([]string(nil), otherWS...)
	var dev []string
	for i, d := range rootDeps {
		if _, isProd := m.prod[rootNames[i]]; !isProd {
			if _, isDev := m.dev[rootNames[i]]; isDev {
				dev = append(dev, d)
				continue
			}
		}
		prod = append(prod, d)
	}
	return out, yarnMarkDev(out, nodes, idx, prod, dev), nil
}

// yarnSkipRanges are the non-registry range prefixes; a dist tag may start with "git" ("github-tag"), so git specs
// are matched by "git+", "git:" and "git@" only.
var yarnSkipRanges = []string{"file:", "link:", "workspace:", "portal:", "git+", "git:", "git@", "github:", "http"}

// yarnClassicDep splits a dependency line `    name "range"` (name may be quoted).
func yarnClassicDep(line string) (name, rng string, ok bool) {
	s := strings.TrimSpace(line)
	if strings.HasPrefix(s, `"`) {
		end := strings.IndexByte(s[1:], '"')
		if end < 0 {
			return "", "", false
		}
		name, s = s[1:end+1], strings.TrimSpace(s[end+2:])
	} else {
		var found bool
		if name, s, found = strings.Cut(s, " "); !found {
			return "", "", false
		}
		s = strings.TrimSpace(s)
	}
	return name, strings.Trim(s, `"`), name != ""
}

// parseYarnClassic walks the lines in place (no copy of the file). The dependency graph (descriptor index,
// dependency lists) is built only when the manifest allows the dev marking, and only up to maxDevEdges
// descriptors.
func parseYarnClassic(data, manifest []byte) ([]Package, string, error) {
	note := noteDevNoManif
	var m rootManifest
	if manifest != nil {
		var ok bool
		switch m, ok = parseManifest(manifest); {
		case !ok:
			note = noteDevBadManif
		case m.workspaces:
			note = noteDevWorkspace
		default:
			note = ""
		}
	}
	graph := note == ""
	var out []Package
	var nodes []devNode
	idx := map[string]int{}
	descCount := 0
	var descs []string // descriptors of the current entry (only the first one without the graph)
	cur := devNode{pkg: -1}
	name := "" // empty = current entry skipped
	inDeps := false
	flush := func() {
		if graph && descs != nil {
			for _, d := range descs {
				idx[d] = len(nodes)
			}
			nodes = append(nodes, cur)
		}
		descs, cur = nil, devNode{pkg: -1}
	}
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
			flush()
			name, inDeps = "", false
			if !strings.HasSuffix(line, ":") {
				continue
			}
			header := strings.TrimSuffix(line, ":")
			if graph {
				if descCount += strings.Count(header, ", ") + 1; descCount > maxDevEdges {
					graph, note, idx, nodes = false, noteDevTooLarge, nil, nil
				}
			}
			if graph {
				for _, d := range strings.Split(header, ", ") {
					descs = append(descs, strings.Trim(d, `"`))
				}
			} else {
				first, _, _ := strings.Cut(header, ", ")
				descs = []string{strings.Trim(first, `"`)}
			}
			name = yarnPackageName(descs[0])
			continue
		}
		if strings.HasPrefix(line, "    ") {
			if inDeps && graph {
				if n, r, ok := yarnClassicDep(line); ok {
					cur.deps = append(cur.deps, n+"@"+r)
				}
			}
			continue
		}
		inDeps = line == "  dependencies:" || line == "  optionalDependencies:"
		if v, ok := strings.CutPrefix(line, `  version "`); ok && name != "" {
			v = strings.TrimSuffix(v, `"`)
			if validNpmVersion(v) {
				cur.pkg = len(out)
				out = append(out, Package{Ecosystem: NPM, Name: name, Version: v})
				if len(out) > MaxPackages {
					return nil, "", ErrTooManyPackages
				}
			}
		}
	}
	flush()
	if !graph {
		return out, note, nil
	}
	var prod, dev []string
	for n, r := range m.prod {
		prod = append(prod, n+"@"+r)
	}
	for n, r := range m.dev {
		dev = append(dev, n+"@"+r)
	}
	return out, yarnMarkDev(out, nodes, idx, prod, dev), nil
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
