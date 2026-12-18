package lockfile

import (
	"strings"

	"go.yaml.in/yaml/v3"
)

type pnpmVersion string

func (v *pnpmVersion) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*v = pnpmVersion(n.Value)
	}
	return nil
}

// pnpmDep is an importer dependency: a bare version string (v5) or {specifier, version}.
type pnpmDep struct{ Version string }

func (d *pnpmDep) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		d.Version = n.Value
	case yaml.MappingNode:
		var m struct {
			Version string `yaml:"version"`
		}
		if err := n.Decode(&m); err != nil {
			return err
		}
		d.Version = m.Version
	}
	return nil
}

type pnpmImporter struct {
	Dependencies         map[string]pnpmDep `yaml:"dependencies"`
	OptionalDependencies map[string]pnpmDep `yaml:"optionalDependencies"`
}

type pnpmLock struct {
	LockfileVersion pnpmVersion             `yaml:"lockfileVersion"`
	Importers       map[string]pnpmImporter `yaml:"importers"`
	Packages        map[string]struct {
		Dev bool `yaml:"dev"`
	} `yaml:"packages"`
	Snapshots map[string]struct {
		Dependencies         map[string]string `yaml:"dependencies"`
		OptionalDependencies map[string]string `yaml:"optionalDependencies"`
	} `yaml:"snapshots"`
}

func parsePnpm(data []byte) ([]Package, error) {
	var l pnpmLock
	if err := yaml.Unmarshal(data, &l); err != nil {
		return nil, fail("pnpm", "invalid YAML")
	}
	v := string(l.LockfileVersion)
	major, minor, _ := strings.Cut(v, ".")
	switch {
	case major == "5" && (minor == "3" || minor == "4"), major == "6", major == "9":
	default:
		if len(v) > 20 {
			v = v[:20]
		}
		return nil, fail("pnpm", "unsupported pnpm lockfile version %s", strings.ToValidUTF8(v, ""))
	}

	var out []Package
	var dev map[string]bool // v9: package keys not reachable from the importers
	if major == "9" {
		dev = pnpmUnreachable(&l)
	}
	for key := range l.Packages {
		var name, ver string
		var ok bool
		switch major {
		case "5":
			name, ver, ok = splitPnpmV5(key)
		default:
			name, ver, ok = splitNameAtVersion(strings.TrimPrefix(cutAt(key, "("), "/"))
		}
		if !ok || !validNpmVersion(ver) {
			continue
		}
		isDev := l.Packages[key].Dev
		if major == "9" {
			isDev = dev[name+"@"+ver]
		}
		out = append(out, Package{Ecosystem: NPM, Name: name, Version: ver, Dev: isDev})
	}
	return out, nil
}

func cutAt(s, sep string) string {
	if i := strings.Index(s, sep); i >= 0 {
		return s[:i]
	}
	return s
}

// splitPnpmV5 splits "/<name>/<version>[_peers]" at the last "/".
func splitPnpmV5(key string) (name, ver string, ok bool) {
	key = strings.TrimPrefix(key, "/")
	i := strings.LastIndexByte(key, '/')
	if i <= 0 {
		return "", "", false
	}
	return key[:i], cutAt(key[i+1:], "_"), true
}

// pnpmKey builds the snapshot key "<name>@<version>" of a dependency; a version that already
// contains "@" (alias) is the key itself. link: values give "".
func pnpmKey(name, version string) string {
	version = cutAt(version, "(")
	if version == "" || strings.HasPrefix(version, "link:") {
		return ""
	}
	if strings.Contains(version, "@") {
		return version
	}
	return name + "@" + version
}

// pnpmUnreachable returns the package keys of a v9 lockfile that no importer reaches through
// dependencies and optionalDependencies. With no importers nothing is dev.
func pnpmUnreachable(l *pnpmLock) map[string]bool {
	reached := map[string]bool{}
	var queue []string
	push := func(k string) {
		if k != "" && !reached[k] {
			reached[k] = true
			queue = append(queue, k)
		}
	}
	for _, imp := range l.Importers {
		for _, m := range []map[string]pnpmDep{imp.Dependencies, imp.OptionalDependencies} {
			for name, d := range m {
				push(pnpmKey(name, d.Version))
			}
		}
	}
	snaps := map[string][]map[string]string{}
	for k, s := range l.Snapshots {
		k = cutAt(k, "(")
		snaps[k] = append(snaps[k], s.Dependencies, s.OptionalDependencies)
	}
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		for _, m := range snaps[k] {
			for name, ver := range m {
				push(pnpmKey(name, ver))
			}
		}
	}
	dev := map[string]bool{}
	if len(l.Importers) == 0 {
		return dev
	}
	for key := range l.Packages {
		if k := cutAt(key, "("); !reached[k] {
			dev[k] = true
		}
	}
	return dev
}
