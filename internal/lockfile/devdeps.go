package lockfile

import (
	"bytes"
	"encoding/json"
)

// maxDevEdges bounds the dependency graph of the dev-dependency marking (yarn, bun).
const maxDevEdges = 1_000_000

const (
	noteDevTooLarge  = "dev dependencies not detected: the lockfile is too large"
	noteDevNoManif   = "dev dependencies not detected: package.json is missing next to yarn.lock"
	noteDevBadManif  = "dev dependencies not detected: package.json cannot be read"
	noteDevWorkspace = "dev dependencies not detected in yarn workspaces"
)

// devNode is one lockfile entry in the dependency graph. pkg is the index of its package in the parser's
// result, or -1 for an entry that is not a registry package (workspace, git, file).
type devNode struct {
	pkg  int
	deps []string
}

// markDev sets Dev on pkgs: Dev = reachable from a dev root and not from a prod root. Entries reachable
// from no root stay prod. resolve maps a dependency of node `from` to a node. It returns false (nothing
// changed) when the graph has more than maxDevEdges edges.
func markDev(pkgs []Package, nodes []devNode, resolve func(from int, dep string) (int, bool), prodRoots, devRoots []int) bool {
	edges := make([][]int, len(nodes))
	total := 0
	for i, n := range nodes {
		total += len(n.deps)
		if total > maxDevEdges {
			return false
		}
		for _, d := range n.deps {
			if to, ok := resolve(i, d); ok {
				edges[i] = append(edges[i], to)
			}
		}
	}
	reach := func(roots []int) []bool {
		seen := make([]bool, len(nodes))
		stack := append([]int(nil), roots...)
		for len(stack) > 0 {
			i := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if seen[i] {
				continue
			}
			seen[i] = true
			stack = append(stack, edges[i]...)
		}
		return seen
	}
	prod, dev := reach(prodRoots), reach(devRoots)
	for i, n := range nodes {
		if n.pkg >= 0 && dev[i] && !prod[i] {
			pkgs[n.pkg].Dev = true
		}
	}
	return true
}

// rootManifest is the part of a package.json that the dev marking reads.
type rootManifest struct {
	prod, dev  map[string]string // name -> range
	workspaces bool
}

// parseManifest reads the dependency maps; values that are not strings are ignored.
func parseManifest(data []byte) (rootManifest, bool) {
	var m struct {
		Dependencies         map[string]json.RawMessage `json:"dependencies"`
		OptionalDependencies map[string]json.RawMessage `json:"optionalDependencies"`
		PeerDependencies     map[string]json.RawMessage `json:"peerDependencies"`
		DevDependencies      map[string]json.RawMessage `json:"devDependencies"`
		Workspaces           json.RawMessage            `json:"workspaces"`
	}
	if json.Unmarshal(data, &m) != nil {
		return rootManifest{}, false
	}
	out := rootManifest{prod: map[string]string{}, dev: map[string]string{}}
	add := func(dst map[string]string, src map[string]json.RawMessage) {
		for k, raw := range src {
			var v string
			if json.Unmarshal(raw, &v) == nil {
				dst[k] = v
			}
		}
	}
	add(out.prod, m.Dependencies)
	add(out.prod, m.OptionalDependencies)
	add(out.prod, m.PeerDependencies)
	add(out.dev, m.DevDependencies)
	if w := bytes.TrimSpace(m.Workspaces); len(w) > 0 && !bytes.Equal(w, []byte("null")) {
		out.workspaces = true
	}
	return out, true
}
