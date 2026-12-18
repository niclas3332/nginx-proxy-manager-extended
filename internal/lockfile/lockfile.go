// Package lockfile parses dependency lockfiles (npm, pnpm, yarn, bun, composer)
// into a list of registry packages. It never runs code from a lockfile.
package lockfile

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
)

// Ecosystem is the OSV ecosystem name of a package.
type Ecosystem string

const (
	NPM       Ecosystem = "npm"
	Packagist Ecosystem = "Packagist"
)

// Target kinds used by hooks and the security service.
const (
	KindSite = "site"
	KindApp  = "app"
)

// Package is one registry package of a lockfile.
type Package struct {
	Ecosystem Ecosystem `json:"e"`
	Name      string    `json:"n"`
	Version   string    `json:"v"`
	Dev       bool      `json:"d,omitempty"`
	Lockfiles []int     `json:"l,omitempty"` // indexes into Inventory.Lockfiles (set by BuildInventory)
	// Usage is UsageImported or UsageNotImported (set by MarkUsage); empty = unknown.
	Usage string `json:"u,omitempty"`
}

// File is a lockfile read from a version or a commit tree.
type File struct {
	Path string // relative, "/" separated
	Data []byte
	// Refused is the refusal text of a commit-tree candidate that FindFS did not read (Data is empty): a git build
	// whose tree lockfiles were all refused hands them over, so the inventory shows why nothing was scanned.
	Refused string
	// Manifest is the package.json next to a yarn.lock (≤ 1 MiB), nil when absent or unreadable; it tells
	// dev from prod dependencies. It does not count against the lockfile budget.
	Manifest []byte
	// Imports is the import check of the source tree the lockfile came from (P18; set by git builds on every file of
	// the commit tree); nil = not scanned.
	Imports *Imports
}

// Info describes one lockfile of an inventory.
type Info struct {
	Path, Kind  string // Kind: npm|pnpm|yarn|yarn-berry|bun|composer
	Packages    int
	Error, Note string // Error: not parsed; Note: hints
}

const (
	MaxFileBytes  = 32 << 20
	MaxTotalBytes = 64 << 20
	MaxFiles      = 8
	MaxPackages   = 50000
)

// Names are the lockfile base names npme reads.
var Names = []string{"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "composer.lock"}

// ErrTooManyPackages is returned by every parser as soon as a lockfile lists more than MaxPackages packages.
var ErrTooManyPackages = errors.New("lockfile has more than 50000 packages")

const bunBinaryMessage = "bun.lockb is binary and cannot be read. Run bun install --save-text-lockfile --frozen-lockfile --lockfile-only (Bun 1.2+) and commit bun.lock."

// Parse dispatches by base name ("node_modules/.package-lock.json" is npm).
// For an unknown name the kind is empty.
func Parse(p string, data []byte) (kind string, pkgs []Package, err error) {
	kind, pkgs, _, err = parse(p, data, nil)
	return kind, pkgs, err
}

// ParseFile is Parse for a File: a yarn.lock uses File.Manifest to mark dev dependencies. The note says why
// dev information is missing.
func ParseFile(f File) (kind string, pkgs []Package, note string, err error) {
	return parse(f.Path, f.Data, f.Manifest)
}

func parse(p string, data, manifest []byte) (kind string, pkgs []Package, note string, err error) {
	base := path.Base(p)
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json", ".package-lock.json":
		kind = "npm"
	case "pnpm-lock.yaml":
		kind = "pnpm"
	case "yarn.lock":
		kind = "yarn"
		if isYarnBerry(data) {
			kind = "yarn-berry"
		}
	case "bun.lock", "bun.lockb":
		kind = "bun"
	case "composer.lock":
		kind = "composer"
	default:
		return "", nil, "", fail("lockfile", "unknown lockfile name")
	}
	if len(data) > MaxFileBytes {
		return kind, nil, "", errors.New("lockfile is larger than 32 MiB")
	}
	switch kind {
	case "npm":
		pkgs, err = parseNpm(data)
	case "pnpm":
		pkgs, err = parsePnpm(data)
	case "yarn", "yarn-berry":
		pkgs, note, err = parseYarn(data, manifest)
	case "bun":
		if base == "bun.lockb" {
			return kind, nil, "", errors.New(bunBinaryMessage)
		}
		pkgs, note, err = parseBun(data)
	case "composer":
		pkgs, err = parseComposer(data)
	}
	if err != nil {
		return kind, nil, "", err
	}
	sortPackages(pkgs)
	return kind, pkgs, note, nil
}

// fail builds a parser error that carries the kind and the parser message only, at most 200 characters.
func fail(kind, format string, args ...any) error {
	msg := kind + " lockfile: " + fmt.Sprintf(format, args...)
	if len(msg) > 200 {
		msg = strings.ToValidUTF8(msg[:200], "")
	}
	return errors.New(msg)
}

func sortPackages(p []Package) {
	sort.SliceStable(p, func(i, j int) bool {
		if p[i].Name != p[j].Name {
			return p[i].Name < p[j].Name
		}
		return p[i].Version < p[j].Version
	})
}

// splitNameAtVersion splits "name@rest" at the first "@" after position 0 (scopes keep their own "@").
func splitNameAtVersion(s string) (name, rest string, ok bool) {
	if len(s) < 2 {
		return "", "", false
	}
	i := strings.IndexByte(s[1:], '@')
	if i < 0 {
		return "", "", false
	}
	return s[:i+1], s[i+2:], true
}
