package segments

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// kvKey holds {"segments":[Segment]}.
const kvKey = "analytics.segments"

type stored struct {
	Segments []Segment `json:"segments"`
}

// load reads the stored segments; a missing key is none. An unreadable value is an error, so a change never
// overwrites it.
func (s *Service) load(ctx context.Context) ([]Segment, error) {
	v, ok, err := s.o.Store.KVGet(ctx, kvKey)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", kvKey, err)
	}
	if !ok {
		return []Segment{}, nil
	}
	var st stored
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		return nil, fmt.Errorf("read %s: %w", kvKey, err)
	}
	if st.Segments == nil {
		st.Segments = []Segment{}
	}
	return st.Segments, nil
}

func (s *Service) save(ctx context.Context, list []Segment) error {
	b, err := json.Marshal(stored{Segments: list})
	if err != nil {
		return err
	}
	return s.o.Store.KVSet(ctx, kvKey, string(b))
}

// List returns every segment in the stored order (oldest first), local and fleet ones.
func (s *Service) List(ctx context.Context) ([]Segment, error) {
	return s.load(ctx)
}

// Get returns the segment with this ID (ErrNotFound).
func (s *Service) Get(ctx context.Context, id string) (Segment, error) {
	list, err := s.load(ctx)
	if err != nil {
		return Segment{}, err
	}
	i := slices.IndexFunc(list, func(x Segment) bool { return x.ID == id })
	if i < 0 {
		return Segment{}, ErrNotFound
	}
	return list[i], nil
}

// check validates in for the list (without the segment skip): name unique (ErrExists), fleet only on a controller
// (ErrWrongRole).
func (s *Service) check(ctx context.Context, list []Segment, in *Segment, skip string) error {
	if err := Normalize(in); err != nil {
		return err
	}
	for _, x := range list {
		if x.ID != skip && strings.EqualFold(x.Name, in.Name) {
			return ErrExists
		}
	}
	if in.Fleet {
		ok, err := s.controller(ctx)
		if err != nil {
			return err
		}
		if !ok {
			return ErrWrongRole
		}
	}
	return nil
}

func (s *Service) record(ctx context.Context, p authz.Principal, ip, action string, seg Segment) {
	if s.o.Audit == nil {
		return
	}
	if err := s.o.Audit.Record(context.WithoutCancel(ctx), p, ip, action, "analytics_segment", seg.ID,
		map[string]any{"name": seg.Name}); err != nil {
		s.o.Log.Error("writing audit entry failed", "action", action, "error", err)
	}
}

// Create validates and stores a new segment (audit analytics_segment.created); dryRun only validates. Errors:
// *hosts.ValidationError (also the 101st segment), ErrExists, ErrWrongRole.
func (s *Service) Create(ctx context.Context, p authz.Principal, ip string, in Segment, dryRun bool) (Segment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.load(ctx)
	if err != nil {
		return Segment{}, err
	}
	if len(list) >= MaxSegments {
		return Segment{}, &hosts.ValidationError{Field: "segments", Reason: fmt.Sprintf("at most %d saved filters; delete one first", MaxSegments)}
	}
	if err := s.check(ctx, list, &in, ""); err != nil {
		return Segment{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return Segment{}, err
	}
	now := s.o.Now().UnixMilli()
	in.ID, in.CreatedAt, in.UpdatedAt, in.UpdatedBy = id.String(), now, now, p.Label
	if dryRun {
		return in, nil
	}
	if err := s.save(ctx, append(list, in)); err != nil {
		return Segment{}, err
	}
	s.record(ctx, p, ip, "analytics_segment.created", in)
	return in, nil
}

// Update replaces the segment with this ID (audit analytics_segment.updated); dryRun only validates.
func (s *Service) Update(ctx context.Context, p authz.Principal, ip, id string, in Segment, dryRun bool) (Segment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.load(ctx)
	if err != nil {
		return Segment{}, err
	}
	i := slices.IndexFunc(list, func(x Segment) bool { return x.ID == id })
	if i < 0 {
		return Segment{}, ErrNotFound
	}
	if err := s.check(ctx, list, &in, id); err != nil {
		return Segment{}, err
	}
	in.ID, in.CreatedAt, in.UpdatedAt, in.UpdatedBy = id, list[i].CreatedAt, s.o.Now().UnixMilli(), p.Label
	if dryRun {
		return in, nil
	}
	list[i] = in
	if err := s.save(ctx, list); err != nil {
		return Segment{}, err
	}
	s.record(ctx, p, ip, "analytics_segment.updated", in)
	return in, nil
}

// Delete removes the segment with this ID (audit analytics_segment.deleted) and resolves its open alert; dryRun
// only checks that it exists.
func (s *Service) Delete(ctx context.Context, p authz.Principal, ip, id string, dryRun bool) (Segment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.load(ctx)
	if err != nil {
		return Segment{}, err
	}
	i := slices.IndexFunc(list, func(x Segment) bool { return x.ID == id })
	if i < 0 {
		return Segment{}, ErrNotFound
	}
	seg := list[i]
	if dryRun {
		return seg, nil
	}
	if err := s.save(ctx, slices.Delete(list, i, i+1)); err != nil {
		return Segment{}, err
	}
	s.record(ctx, p, ip, "analytics_segment.deleted", seg)
	s.resolve(seg.ID)
	return seg, nil
}
