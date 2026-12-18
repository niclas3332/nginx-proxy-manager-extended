// Package events is the registry of notification event types and the publisher interface.
// It depends on the standard library only, so every package can publish events.
package events

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"
)

type Severity string

const (
	Info     Severity = "info"
	Warning  Severity = "warning"
	Critical Severity = "critical"
)

// Type describes one kind of event.
type Type struct {
	ID, Name, Description string
	Severity              Severity // default severity
	HostScoped            bool     // events name hosts; rules can filter by host
	Fields                []string // keys of Event.Fields, documented for templates
	Internal              bool     // not selectable in rules (notify.test)
}

const (
	CertOrderFailed   = "cert.order_failed"
	CertExpiring      = "cert.expiring"
	LoginNewIP        = "auth.login_new_ip"
	ReleaseAvailable  = "npme.release_available"
	NginxReloadFailed = "nginx.reload_failed"
	NotifyTest        = "notify.test"
)

// Event is one occurrence of a Type.
type Event struct {
	Type     string
	Key      string   // dedup key; "" = Type
	Severity Severity // "" = the type's severity
	Title    string   // cut to 200 characters by the service
	Message  string   // cut to 2000 characters
	HostIDs  []string
	Fields   map[string]string // values cut to 1000 characters; never secrets
	Path     string            // admin UI path ("/certificates/<id>"), "" for none
	Time     time.Time         // zero = now
	// Repeat marks a reminder of a condition that is still open: it is stored only when a rule sends it.
	Repeat bool
}

// QueueSize is the length of the publisher queue: Publish and Resolve never block, a full queue drops. 2048 holds
// the down and up events of a mass outage of every monitor.
const QueueSize = 2048

// Publisher is what other packages use to raise and resolve events.
type Publisher interface {
	Publish(e Event)
	Resolve(eventType, key string)
}

// Nop is a Publisher that does nothing.
type Nop struct{}

func (Nop) Publish(Event)          {}
func (Nop) Resolve(string, string) {}

var (
	mu    sync.RWMutex
	types = map[string]Type{}
	idRe  = regexp.MustCompile(`^[a-z][a-z_]*(\.[a-z_]+)+$`)
)

// Register adds t. It panics on an ID that does not match ^[a-z][a-z_]*(\.[a-z_]+)+$ or on a duplicate.
func Register(t Type) {
	if !idRe.MatchString(t.ID) {
		panic(fmt.Sprintf("events: invalid type ID %q", t.ID))
	}
	mu.Lock()
	defer mu.Unlock()
	if _, ok := types[t.ID]; ok {
		panic(fmt.Sprintf("events: duplicate type %q", t.ID))
	}
	types[t.ID] = t
}

func Lookup(id string) (Type, bool) {
	mu.RLock()
	defer mu.RUnlock()
	t, ok := types[id]
	return t, ok
}

// All returns every registered type sorted by ID, internal ones included.
func All() []Type {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Type, 0, len(types))
	for _, t := range types {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

type tee []Publisher

func (t tee) Publish(e Event) {
	for i, p := range t {
		c := e // the last consumer gets the original, every other one its own copy (taken before anyone has it)
		if i < len(t)-1 {
			c.Fields, c.HostIDs = maps.Clone(e.Fields), slices.Clone(e.HostIDs)
		}
		p.Publish(c)
	}
}

func (t tee) Resolve(eventType, key string) {
	for _, p := range t {
		p.Resolve(eventType, key)
	}
}

// Tee returns a Publisher that forwards every call to each of ps in order (nil entries skipped).
func Tee(ps ...Publisher) Publisher {
	t := make(tee, 0, len(ps))
	for _, p := range ps {
		if p != nil {
			t = append(t, p)
		}
	}
	return t
}
