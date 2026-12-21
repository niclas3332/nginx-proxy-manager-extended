package configdoc

import (
	"context"
	"fmt"
	"strings"
)

// The segments section: the saved analytics filters of this instance (stage 6, before the settings). Matched by name
// (case-insensitive, like the store). The host is named (Host; "" none, "_" the default server). Fleet saved filters
// are kept on a fleet controller for every instance and are never part of the document.

const opUpdateSegment = "update-analytics-segment"

// Segment is a saved analytics filter: the body of update-analytics-segment with its host by name. Host left out (nil)
// keeps the stored host (a new saved filter: none). HostKey picks one of several hosts with the name (see Monitor).
type Segment struct {
	Name    string         `yaml:"name"`
	Host    *string        `yaml:"host,omitempty"`
	HostKey string         `yaml:"host_key,omitempty"`
	Body    map[string]any `yaml:",inline"`
}

func exportSegments(ctx context.Context, e *Exporter, d *Doc) error {
	if e.HostID != "" {
		return nil
	}
	list, err := opsList(ctx, e.REST, "list-analytics-segments", "segments")
	if opsSkip(d, "segments", err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, s := range list {
		if s["fleet"] == true {
			continue // kept on the fleet controller for every instance
		}
		body := e.Strip(opUpdateSegment, s)
		for _, k := range []string{"name", "host", "fleet"} {
			delete(body, k)
		}
		seg := Segment{Name: opsStr(s, "name"), Body: body}
		switch id := opsStr(s, "host"); id {
		case "", "_":
			seg.Host = &id
		default:
			name, ok := e.Names.Name(KindHost, id)
			if !ok {
				d.Skipped = append(d.Skipped, fmt.Sprintf("saved filter %q: not exported (its host cannot be read)", seg.Name))
				continue
			}
			seg.Host = &name
			if e.Names.ambiguous(KindHost, name) {
				seg.HostKey = e.Names.hostKeyOf(id)
			}
		}
		d.Segments = append(d.Segments, seg)
	}
	return nil
}

func planSegments(ctx context.Context, p *Planner, d Doc) error {
	if len(d.Segments) == 0 {
		return nil
	}
	stored, re, err := opsListForPlan(ctx, p.REST, "list-analytics-segments", "segments")
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, sg := range d.Segments {
		it := p.Item(KindAnalyticsSegment, sg.Name)
		if !opsReady(p, it, re, seen, strings.ToLower(sg.Name)) {
			continue
		}
		if sg.Body["fleet"] == true {
			it.add(SeverityBlocking, "invalid_input", "A fleet saved filter is not imported: the document holds the saved filters of one instance.")
			continue
		}
		host := opsStr0(sg.Host)
		if host != "" && host != "_" {
			p.RefHost(it, host, sg.HostKey)
		}
		var cur map[string]any
		for _, s := range stored {
			if strings.EqualFold(opsStr(s, "name"), sg.Name) {
				cur = s
				break
			}
		}
		if cur != nil && cur["fleet"] == true {
			it.add(SeverityBlocking, "duplicate_name", "A fleet saved filter has this name: rename one of them in npme.")
		}
		if it.blocked() {
			continue
		}
		opsObject(p, it, "create-analytics-segment", opUpdateSegment, cur, func() (map[string]any, error) {
			body := opsBody(sg.Body, sg.Name)
			if sg.Host != nil || cur == nil { // left out: the stored host stays
				id := host
				if host != "" && host != "_" {
					var err error
					if id, err = opsHostID(p.Names, host, sg.HostKey); err != nil {
						return nil, err
					}
				}
				body["host"] = id
			}
			return body, nil
		}, nil)
	}
	return nil
}
