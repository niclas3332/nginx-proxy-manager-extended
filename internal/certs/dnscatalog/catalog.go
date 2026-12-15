// Package dnscatalog lists the DNS providers of lego with their credential and
// additional settings. providers.json is generated from lego's provider
// descriptors (go generate ./internal/certs/dnscatalog or make dnsproviders).
package dnscatalog

import (
	_ "embed"
	"encoding/json"
	"slices"
	"sort"
)

//go:generate go run ./gen

//go:embed providers.json
var providersJSON []byte

// Field is one environment variable a provider reads.
type Field struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Provider is one lego DNS provider. Credentials and Additional are sorted by
// Name; fields that take a file path are not part of the catalog.
type Provider struct {
	Code        string  `json:"code"`
	Name        string  `json:"name"`
	URL         string  `json:"url"`
	Credentials []Field `json:"credentials"`
	Additional  []Field `json:"additional"`
}

var (
	providers []Provider
	byCode    map[string]Provider
)

func init() {
	if err := json.Unmarshal(providersJSON, &providers); err != nil {
		panic("dnscatalog: invalid providers.json: " + err.Error())
	}
	sort.Slice(providers, func(i, j int) bool { return providers[i].Code < providers[j].Code })
	byCode = make(map[string]Provider, len(providers))
	for _, p := range providers {
		byCode[p.Code] = p
	}
}

// All returns all providers sorted by Code.
func All() []Provider { return slices.Clone(providers) }

// Get returns the provider with the given lego code.
func Get(code string) (Provider, bool) {
	p, ok := byCode[code]
	return p, ok
}

// HasField reports whether name is one of the provider's credential or additional fields.
func (p Provider) HasField(name string) bool {
	for _, f := range p.Credentials {
		if f.Name == name {
			return true
		}
	}
	for _, f := range p.Additional {
		if f.Name == name {
			return true
		}
	}
	return false
}
