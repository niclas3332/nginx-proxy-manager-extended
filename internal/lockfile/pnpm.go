package lockfile

import (
	"strings"

	"go.yaml.in/yaml/v3"
)

type pnpmImporter struct {
	deps []map[string]string // dependencies and optionalDependencies: name -> version
}

type pnpmLock struct {
	version   string
	importers map[string]pnpmImporter
	packages  map[string]bool // key -> dev flag
	snapshots map[string][]map[string]string
}

// readPnpm walks the YAML nodes by hand (see yamlRoot).
func readPnpm(root *yaml.Node) (*pnpmLock, error) {
	l := &pnpmLock{importers: map[string]pnpmImporter{}, packages: map[string]bool{}, snapshots: map[string][]map[string]string{}}
	l.version = scalar(child(root, "lockfileVersion"))
	// depMap reads a mapping name -> version (bare string or {specifier, version}).
	depMap := func(n *yaml.Node) (map[string]string, error) {
		m := map[string]string{}
		err := eachPair(n, func(name string, v *yaml.Node) error {
			if v.Kind == yaml.ScalarNode {
				m[name] = v.Value
				return nil
			}
			ver := ""
			if err := eachPair(v, func(k string, x *yaml.Node) error {
				if k == "version" {
					ver = scalar(x)
				}
				return nil
			}); err != nil {
				return err
			}
			m[name] = ver
			return nil
		})
		return m, err
	}
	pair := func(n *yaml.Node) ([]map[string]string, error) {
		var out []map[string]string
		for _, k := range []string{"dependencies", "optionalDependencies"} {
			m, err := depMap(child(n, k))
			if err != nil {
				return nil, err
			}
			out = append(out, m)
		}
		return out, nil
	}
	if err := eachPair(child(root, "importers"), func(key string, v *yaml.Node) error {
		d, err := pair(v)
		l.importers[key] = pnpmImporter{deps: d}
		return err
	}); err != nil {
		return nil, err
	}
	if err := eachPair(child(root, "packages"), func(key string, v *yaml.Node) error {
		dev := false
		if err := eachPair(v, func(k string, x *yaml.Node) error {
			if k == "dev" {
				dev = scalar(x) == "true"
			}
			return nil
		}); err != nil {
			return err
		}
		l.packages[key] = dev
		return nil
	}); err != nil {
		return nil, err
	}
	if err := eachPair(child(root, "snapshots"), func(key string, v *yaml.Node) error {
		d, err := pair(v)
		l.snapshots[key] = d
		return err
	}); err != nil {
		return nil, err
	}
	return l, nil
}

func parsePnpm(data []byte) ([]Package, error) {
	root, err := yamlRoot("pnpm", data)
	if err != nil {
		return nil, err
	}
	l, err := readPnpm(root)
	if err != nil {
		return nil, fail("pnpm", "%s", err.Error())
	}
	v := l.version
	major, minor, _ := strings.Cut(v, ".")
	switch {
	// "5.4-inlineSpecifiers" (pnpm 7 with use-inline-specifiers-lockfile-format) keeps the 5.x
	// package keys; only the importers carry {specifier, version}, which depMap reads already.
	case major == "5" && (minor == "3" || minor == "4" || minor == "4-inlineSpecifiers"), major == "6", major == "9":
	default:
		if len(v) > 20 {
			v = v[:20]
		}
		return nil, fail("pnpm", "unsupported pnpm lockfile version %s", strings.ToValidUTF8(v, ""))
	}

	var out []Package
	var dev map[string]bool // v9: package keys not reachable from the importers
	if major == "9" {
		dev = pnpmUnreachable(l)
	}
	for key, pkgDev := range l.packages {
		var name, ver string
		var ok bool
		switch major {
		case "5", "6":
			// keys of a non-default registry have no leading "/": skip them (private host names stay local)
			rest, has := strings.CutPrefix(key, "/")
			if !has {
				continue
			}
			if major == "5" {
				name, ver, ok = splitPnpmV5(rest)
			} else {
				if i := strings.Index(rest, "/npm:"); i > 0 { // npm alias "<alias>/npm:<real>@<version>"
					rest = rest[i+len("/npm:"):]
				}
				name, ver, ok = splitNameAtVersion(cutAt(rest, "("))
			}
		default:
			name, ver, ok = splitNameAtVersion(cutAt(key, "("))
		}
		if !ok || !validNpmVersion(ver) {
			continue
		}
		isDev := pkgDev
		if major == "9" {
			isDev = dev[name+"@"+ver]
		}
		out = append(out, Package{Ecosystem: NPM, Name: name, Version: ver, Dev: isDev})
		if len(out) > MaxPackages {
			return nil, ErrTooManyPackages
		}
	}
	return out, nil
}

func cutAt(s, sep string) string {
	if i := strings.Index(s, sep); i >= 0 {
		return s[:i]
	}
	return s
}

// splitPnpmV5 splits "<name>/<version>[_peers]" (key without its leading "/") at the last "/".
func splitPnpmV5(key string) (name, ver string, ok bool) {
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
	for _, imp := range l.importers {
		for _, m := range imp.deps {
			for name, ver := range m {
				push(pnpmKey(name, ver))
			}
		}
	}
	snaps := map[string][]map[string]string{}
	for k, d := range l.snapshots {
		k = cutAt(k, "(")
		snaps[k] = append(snaps[k], d...)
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
	if len(l.importers) == 0 {
		return dev
	}
	for key := range l.packages {
		if k := cutAt(key, "("); !reached[k] {
			dev[k] = true
		}
	}
	return dev
}
