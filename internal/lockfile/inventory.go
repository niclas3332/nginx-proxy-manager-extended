package lockfile

import (
	"sort"
	"strings"
)

// Inventory is the package list of one version.
type Inventory struct {
	Lockfiles []Info
	Packages  []Package // sorted by ecosystem, name, version; deduplicated (Ruling 4)
	Truncated bool
}

const publicLockfileNote = "This lockfile is served publicly by the site. Move it to .npme/."

type pkgKey struct {
	eco       Ecosystem
	name, ver string
}

// BuildInventory parses files (Parse), merges refused infos, applies the limits and the public-lockfile note
// (site versions: a lockfile outside ".npme/" gets the Ruling 2 note; publicNote=true).
// Parsed files come first in Lockfiles, refused infos follow.
func BuildInventory(files []File, refused []Info, publicNote bool) Inventory {
	inv := Inventory{}
	byKey := map[pkgKey]*Package{}
	for i, f := range files {
		if f.Refused != "" {
			inv.Lockfiles = append(inv.Lockfiles, Info{Path: f.Path, Error: f.Refused})
			continue
		}
		kind, pkgs, note, err := ParseFile(f)
		info := Info{Path: f.Path, Kind: kind, Packages: len(pkgs)}
		if err != nil {
			info.Error = err.Error()
			info.Packages = 0
			pkgs = nil
		}
		info.Note = note
		if publicNote && !strings.HasPrefix(f.Path, ".npme/") {
			if info.Note != "" {
				info.Note += "; "
			}
			info.Note += publicLockfileNote
		}
		inv.Lockfiles = append(inv.Lockfiles, info)
		for _, p := range pkgs {
			k := pkgKey{p.Ecosystem, p.Name, p.Version}
			if e, ok := byKey[k]; ok {
				e.Dev = e.Dev && p.Dev
				if e.Lockfiles[len(e.Lockfiles)-1] != i {
					e.Lockfiles = append(e.Lockfiles, i)
				}
				continue
			}
			np := p
			np.Lockfiles = []int{i}
			byKey[k] = &np
		}
	}
	inv.Lockfiles = append(inv.Lockfiles, refused...)
	for _, p := range byKey {
		inv.Packages = append(inv.Packages, *p)
	}
	sort.Slice(inv.Packages, func(i, j int) bool {
		a, b := inv.Packages[i], inv.Packages[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	if len(inv.Packages) > MaxPackages {
		inv.Packages = inv.Packages[:MaxPackages]
		inv.Truncated = true
	}
	return inv
}
