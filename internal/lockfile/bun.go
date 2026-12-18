package lockfile

import (
	"bytes"
	"encoding/json"
	"strings"
)

func parseBun(data []byte) ([]Package, error) {
	var l struct {
		Packages map[string]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(stripJSONC(data), &l); err != nil {
		return nil, jsonErr("bun", err)
	}
	var out []Package
	for _, raw := range l.Packages {
		var entry []json.RawMessage
		if json.Unmarshal(raw, &entry) != nil || len(entry) == 0 {
			continue // a malformed entry is skipped, the others are read
		}
		var spec string
		if json.Unmarshal(entry[0], &spec) != nil {
			continue
		}
		name, res, ok := splitNameAtVersion(spec)
		if !ok {
			continue
		}
		if rest, isAlias := strings.CutPrefix(res, "npm:"); isAlias { // alias@npm:real@1.2.3
			if name, res, ok = splitNameAtVersion(rest); !ok {
				continue
			}
		}
		if validNpmVersion(res) {
			out = append(out, Package{Ecosystem: NPM, Name: name, Version: res})
			if len(out) > MaxPackages {
				return nil, ErrTooManyPackages
			}
		}
	}
	return out, nil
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
