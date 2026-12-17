package events

import (
	"sort"
	"testing"
)

func TestRegistry(t *testing.T) {
	ty, ok := Lookup(CertOrderFailed)
	if !ok || ty.Severity != Warning || !ty.HostScoped {
		t.Fatalf("lookup: %+v %v", ty, ok)
	}
	if ty, ok := Lookup(MonitorDown); !ok || ty.Severity != Warning || !ty.HostScoped {
		t.Fatalf("lookup monitor down: %+v %v", ty, ok)
	}
	all := All()
	if len(all) != 8 || !sort.SliceIsSorted(all, func(i, j int) bool { return all[i].ID < all[j].ID }) {
		t.Fatalf("all: %+v", all)
	}
	mustPanic := func(name string, ty Type) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: no panic", name)
			}
		}()
		Register(ty)
	}
	mustPanic("bad id", Type{ID: "Bad ID"})
	mustPanic("duplicate", Type{ID: CertExpiring})
}
