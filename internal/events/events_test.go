package events

import (
	"reflect"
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
	if ty, ok := Lookup(SpikeStarted); !ok || ty.Severity != Warning || !ty.HostScoped {
		t.Fatalf("lookup spike: %+v %v", ty, ok)
	}
	if ty, ok := Lookup(ScannerBlocked); !ok || ty.Severity != Info {
		t.Fatalf("lookup scanner blocked: %+v %v", ty, ok)
	}
	if ty, ok := Lookup(SiteDeployed); !ok || ty.Severity != Info || !ty.HostScoped {
		t.Fatalf("lookup site deployed: %+v %v", ty, ok)
	}
	if ty, ok := Lookup(SiteDeployFailed); !ok || ty.Severity != Warning {
		t.Fatalf("lookup site deploy failed: %+v %v", ty, ok)
	}
	if ty, ok := Lookup(AppCrashLoop); !ok || ty.Severity != Critical || !ty.HostScoped {
		t.Fatalf("lookup app crash loop: %+v %v", ty, ok)
	}
	if ty, ok := Lookup(SecurityVulnerabilitiesFound); !ok || ty.Severity != Warning || !ty.HostScoped {
		t.Fatalf("lookup security: %+v %v", ty, ok)
	}
	all := All()
	if len(all) != 25 || !sort.SliceIsSorted(all, func(i, j int) bool { return all[i].ID < all[j].ID }) {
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

type recorder struct {
	name  string
	calls *[]string
}

func (r recorder) Publish(e Event) { *r.calls = append(*r.calls, r.name+" publish "+e.Type) }
func (r recorder) Resolve(typ, key string) {
	*r.calls = append(*r.calls, r.name+" resolve "+typ+" "+key)
}

func TestTee(t *testing.T) {
	var calls []string
	p := Tee(recorder{"a", &calls}, recorder{"b", &calls})
	p.Publish(Event{Type: SpikeStarted})
	p.Resolve(SpikeEnded, "h1")
	want := []string{"a publish errors.spike", "b publish errors.spike", "a resolve errors.spike_ended h1", "b resolve errors.spike_ended h1"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls %v", calls)
	}

	calls = nil
	p = Tee(nil, recorder{"c", &calls})
	p.Publish(Event{Type: ScannerBlocked})
	p.Resolve(ScannerBlocked, "k")
	if want := []string{"c publish scanner.blocked", "c resolve scanner.blocked k"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls with nil %v", calls)
	}
}
