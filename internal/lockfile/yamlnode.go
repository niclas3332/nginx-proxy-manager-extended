package lockfile

import (
	"errors"

	"go.yaml.in/yaml/v3"
)

// errYAMLAlias is returned for lockfiles that use YAML aliases (*ref); pnpm and yarn never write them.
var errYAMLAlias = errors.New("YAML aliases are not supported")

// MaxYAMLCost bounds the yaml.Node tree before yaml.Unmarshal builds it. yaml.v3 allocates about 190 bytes
// per node, so without a bound a 32 MiB flow-style file ("{a,a,a,…}") needs more than 3 GiB. For every
// shape measured, YAMLCost is at least the node count; the worst shape takes about 190 bytes of peak heap
// per cost unit, so an accepted file stays below about 220 MiB. A generated pnpm v9 file with 5,000
// packages costs 0.36 M. The config document parser (internal/configdoc) uses the same bound.
const MaxYAMLCost = 1_200_000

// YAMLCost is a linear upper estimate of the yaml.Node count of data: 2 per ':' and ',' (a pair is two
// nodes), 3 per '?', 4 per '#', 1 per bracket, '-', tag, anchor and line break, plus 1 per 32 bytes for the scalar
// text. It stops counting above limit. Call it before any yaml.Unmarshal, also into a yaml.Node.
func YAMLCost(data []byte, limit int) int {
	n := 1 + len(data)/32
	for _, c := range data {
		switch c {
		case ',', ':':
			n += 2
		case '?':
			n += 3
		case '#':
			n += 4 // a comment line costs yaml.v3 more than its bytes (comments are kept on the nodes)
		case '[', ']', '{', '}', '-', '!', '&', '\n':
			n++
		default:
			continue
		}
		if n > limit {
			return n
		}
	}
	return n
}

// yamlRoot parses data into the top-level mapping node without decoding it (decoding into Go maps
// does a quadratic duplicate-key check). Nothing is expanded, so aliases cost nothing here.
// A file above MaxYAMLCost is refused before parsing.
func yamlRoot(kind string, data []byte) (*yaml.Node, error) {
	if YAMLCost(data, MaxYAMLCost) > MaxYAMLCost {
		return nil, fail(kind, "lockfile is too large or too complex to read (too many YAML entries)")
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fail(kind, "invalid YAML")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return &yaml.Node{}, nil
	}
	return doc.Content[0], nil
}

// eachPair calls f for every key/value pair of a mapping node. Other nodes (null, scalar, sequence)
// have no pairs; an alias node anywhere is an error. A repeated key is reported again (the last one wins
// in the callers' maps).
func eachPair(n *yaml.Node, f func(key string, val *yaml.Node) error) error {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.AliasNode {
		return errYAMLAlias
	}
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind == yaml.AliasNode || v.Kind == yaml.AliasNode {
			return errYAMLAlias
		}
		if k.Kind != yaml.ScalarNode {
			continue
		}
		if err := f(k.Value, v); err != nil {
			return err
		}
	}
	return nil
}

// scalar returns the text of a scalar node, "" for anything else.
func scalar(n *yaml.Node) string {
	if n != nil && n.Kind == yaml.ScalarNode {
		return n.Value
	}
	return ""
}

// child returns the value of key in a mapping node, or nil. An alias value is returned as is, so
// the caller's eachPair refuses it.
func child(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Kind == yaml.ScalarNode && n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
