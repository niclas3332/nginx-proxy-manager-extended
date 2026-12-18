package lockfile

import (
	"encoding/json"
	"strings"
)

type composerLock struct {
	Packages    []composerPkg `json:"packages"`
	PackagesDev []composerPkg `json:"packages-dev"`
}

type composerPkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Dist    struct {
		Type string `json:"type"`
	} `json:"dist"`
}

func parseComposer(data []byte) ([]Package, error) {
	var l composerLock
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, jsonErr("composer", err)
	}
	var out []Package
	add := func(list []composerPkg, dev bool) {
		for _, p := range list {
			if len(out) > MaxPackages {
				return
			}
			if p.Name == "" || p.Dist.Type == "path" || !validComposerVersion(p.Version) {
				continue
			}
			out = append(out, Package{Ecosystem: Packagist, Name: strings.ToLower(p.Name), Version: p.Version, Dev: dev})
		}
	}
	add(l.Packages, false)
	add(l.PackagesDev, true)
	if len(out) > MaxPackages {
		return nil, ErrTooManyPackages
	}
	return out, nil
}
