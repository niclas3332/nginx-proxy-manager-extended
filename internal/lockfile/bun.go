package lockfile

import (
	"bytes"
	"encoding/json"
	"strings"
)

type bunWorkspace struct {
	Dependencies         map[string]json.RawMessage `json:"dependencies"`
	OptionalDependencies map[string]json.RawMessage `json:"optionalDependencies"`
	PeerDependencies     map[string]json.RawMessage `json:"peerDependencies"`
	DevDependencies      map[string]json.RawMessage `json:"devDependencies"`
}

// maxResolveBytes bounds the key bytes the bun dependency resolution looks up (the parent walk of all edges).
const maxResolveBytes = 64 << 20

// bunKeyParent drops the last segment of a nested package key ("@scope/a/b" -> "@scope/a", "a" -> "").
func bunKeyParent(k string) string {
	i := strings.LastIndexByte(k, '/')
	if i < 0 {
		return ""
	}
	// the last segment is "@scope/name" when the part before the slash starts a scope
	if j := strings.LastIndexByte(k[:i], '/'); strings.HasPrefix(k[j+1:i], "@") {
		if j < 0 {
			return ""
		}
		return k[:j]
	}
	return k[:i]
}

func parseBun(data []byte) ([]Package, string, error) {
	var l struct {
		Packages   map[string]json.RawMessage `json:"packages"`
		Workspaces map[string]bunWorkspace    `json:"workspaces"`
	}
	if err := json.Unmarshal(stripJSONC(data), &l); err != nil {
		return nil, "", jsonErr("bun", err)
	}
	var out []Package
	var nodes []devNode
	idx := map[string]int{}
	var nodeKeys []string
	for k, raw := range l.Packages {
		node := devNode{pkg: -1}
		var entry []json.RawMessage
		if json.Unmarshal(raw, &entry) != nil || len(entry) == 0 {
			continue // a malformed entry is skipped, the others are read
		}
		var spec string
		if json.Unmarshal(entry[0], &spec) != nil {
			continue
		}
		if len(entry) > 2 {
			var meta bunWorkspace
			if json.Unmarshal(entry[2], &meta) == nil {
				for _, m := range []map[string]json.RawMessage{meta.Dependencies, meta.OptionalDependencies, meta.PeerDependencies} {
					for d := range m {
						node.deps = append(node.deps, d)
					}
				}
			}
		}
		if name, res, ok := splitNameAtVersion(spec); ok {
			if rest, isAlias := strings.CutPrefix(res, "npm:"); isAlias { // alias@npm:real@1.2.3
				name, res, ok = splitNameAtVersion(rest)
			}
			if ok && validNpmVersion(res) {
				node.pkg = len(out)
				out = append(out, Package{Ecosystem: NPM, Name: name, Version: res})
				if len(out) > MaxPackages {
					return nil, "", ErrTooManyPackages
				}
			}
		}
		idx[k] = len(nodes)
		nodes = append(nodes, node)
		nodeKeys = append(nodeKeys, k)
	}
	// resolve walks the parents of a node's key; each step costs the key length, so a very deep key would
	// make the walk quadratic. The bytes looked up count against maxResolveBytes; when they run out, the
	// dev marking is dropped (noteDevTooLarge).
	work, exhausted := 0, false
	var buf []byte
	resolve := func(from int, dep string) (int, bool) {
		if exhausted {
			return 0, false
		}
		for k := nodeKeys[from]; k != ""; k = bunKeyParent(k) {
			if work += len(k) + 1 + len(dep); work > maxResolveBytes {
				exhausted = true
				return 0, false
			}
			buf = append(append(append(buf[:0], k...), '/'), dep...)
			if i, ok := idx[string(buf)]; ok {
				return i, true
			}
		}
		i, ok := idx[dep]
		return i, ok
	}
	var prod, dev []int
	add := func(dst *[]int, m map[string]json.RawMessage) {
		for d := range m {
			if i, ok := idx[d]; ok {
				*dst = append(*dst, i)
			}
		}
	}
	for _, w := range l.Workspaces {
		add(&prod, w.Dependencies)
		add(&prod, w.OptionalDependencies)
		add(&prod, w.PeerDependencies)
		add(&dev, w.DevDependencies)
	}
	if !markDev(out, nodes, resolve, prod, dev) {
		return out, noteDevTooLarge, nil
	}
	if exhausted { // the graph is incomplete: no dev marks at all
		for i := range out {
			out[i].Dev = false
		}
		return out, noteDevTooLarge, nil
	}
	return out, "", nil
}

// stripJSONC removes // and /* */ comments and trailing commas outside strings.
func stripJSONC(in []byte) []byte {
	// pass 1: comments
	var b bytes.Buffer
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '"':
			j := i + 1
			for j < len(in) && in[j] != '"' {
				if in[j] == '\\' {
					j++
				}
				j++
			}
			end := min(j+1, len(in))
			b.Write(in[i:end])
			i = end - 1
		case c == '/' && i+1 < len(in) && in[i+1] == '/':
			for i < len(in) && in[i] != '\n' {
				i++
			}
			b.WriteByte('\n')
		case c == '/' && i+1 < len(in) && in[i+1] == '*':
			end := bytes.Index(in[i+2:], []byte("*/"))
			if end < 0 {
				i = len(in)
			} else {
				i += end + 3
			}
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	// pass 2: trailing commas
	s := b.Bytes()
	var o bytes.Buffer
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			j := i + 1
			for j < len(s) && s[j] != '"' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			end := min(j+1, len(s))
			o.Write(s[i:end])
			i = end - 1
		case ',':
			j := i + 1
			for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
				j++
			}
			if j < len(s) && (s[j] == '}' || s[j] == ']') {
				continue
			}
			o.WriteByte(c)
		default:
			o.WriteByte(c)
		}
	}
	return o.Bytes()
}
