package lockfile

import (
	"encoding/json"
	"errors"
	"strings"
)

const maxNpmDepth = 64

type npmLock struct {
	Packages     map[string]npmPkg `json:"packages"`
	Dependencies map[string]npmDep `json:"dependencies"`
}

type npmPkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Dev     bool   `json:"dev"`
	Link    bool   `json:"link"`
}

type npmDep struct {
	Version      string            `json:"version"`
	Dev          bool              `json:"dev"`
	Dependencies map[string]npmDep `json:"dependencies"`
}

// jsonErr turns a decoder error into a message without any file content.
func jsonErr(kind string, err error) error {
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return fail(kind, "invalid JSON at offset %d", se.Offset)
	}
	return fail(kind, "invalid JSON structure")
}

func parseNpm(data []byte) ([]Package, error) {
	var l npmLock
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, jsonErr("npm", err)
	}
	var out []Package
	if len(l.Packages) > 0 {
		for key, p := range l.Packages {
			i := strings.LastIndex(key, "node_modules/")
			if key == "" || i < 0 || p.Link {
				continue
			}
			name := key[i+len("node_modules/"):]
			if p.Name != "" {
				name = p.Name
			}
			if name == "" || !validNpmVersion(p.Version) {
				continue
			}
			out = append(out, Package{Ecosystem: NPM, Name: name, Version: p.Version, Dev: p.Dev})
			if len(out) > MaxPackages {
				return nil, ErrTooManyPackages
			}
		}
		return out, nil
	}
	if err := walkNpmDeps(l.Dependencies, 1, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func walkNpmDeps(deps map[string]npmDep, depth int, out *[]Package) error {
	if depth > maxNpmDepth {
		return fail("npm", "dependencies are nested deeper than %d levels", maxNpmDepth)
	}
	for name, d := range deps {
		v := d.Version
		if rest, ok := strings.CutPrefix(v, "npm:"); ok { // alias: npm:real@1.2.3
			if i := strings.LastIndexByte(rest, '@'); i > 0 {
				name, v = rest[:i], rest[i+1:]
			}
		}
		if validNpmVersion(v) {
			*out = append(*out, Package{Ecosystem: NPM, Name: name, Version: v, Dev: d.Dev})
			if len(*out) > MaxPackages {
				return ErrTooManyPackages
			}
		}
		if err := walkNpmDeps(d.Dependencies, depth+1, out); err != nil {
			return err
		}
	}
	return nil
}
