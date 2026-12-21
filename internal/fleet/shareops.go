package fleet

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
)

// inUseTimeout bounds the fresh read of an instance's copies before a share is narrowed or a shared object deleted.
const inUseTimeout = 10 * time.Second

// Share status of one object on one instance (ShareInstanceStatus.Status).
const (
	ShareCopied    = "copied"
	SharePending   = "pending"
	ShareSkipped   = "skipped"
	ShareNotShared = "not_shared"
	ShareOffline   = "offline"
)

var (
	// ErrShareInvalid: a share choice with an unknown mode, an unknown instance, or instances without mode selected.
	ErrShareInvalid = errors.New("fleet: invalid share choice")
	// ErrNotShareable: the certificate is neither uploaded nor DNS-01.
	ErrNotShareable = errors.New("fleet: only DNS-01 or uploaded certificates can be shared")
)

// ShareInUseError: a host on an instance uses the copy of the object, so the share cannot be narrowed or the object
// deleted. Error is the detail text of the 409 in_use answer.
type ShareInUseError struct {
	Instance string // instance name
	Host     string // first domain (else name) of the host
}

func (e *ShareInUseError) Error() string {
	return fmt.Sprintf("Used by host %q on instance %q.", e.Host, e.Instance)
}

// ShareObject is one object of the controller that can be shared, as the REST layer read it.
type ShareObject struct {
	Kind, ID, Name string
	// Shareable is false for a certificate that is neither uploaded nor DNS-01 (CertShareable).
	Shareable bool
}

// ShareInstanceStatus is the state of one shared object on one instance.
type ShareInstanceStatus struct {
	InstanceID, Name string
	Status           string // copied|pending|skipped|not_shared|offline
	Reason           string // skip text of the instance, or why the object cannot be shared
	UsedBy           []string
	CopyID           string // ID of the copy on the instance (set with copied, when the instance reported it)
}

// ShareView is an object with its share choice and its state on every instance.
type ShareView struct {
	ShareObject
	Mode      string
	Instances []string // instance IDs, only with mode selected
	Status    []ShareInstanceStatus
}

// defaultMode is the mode of an object without a share row.
func defaultMode(kind string) string {
	if kind == KindChannel || kind == KindAllowList || kind == KindRules || kind == KindFleetBlocks {
		return ShareAll
	}
	return ShareNone
}

// skipLabel is the start of the skip texts the instance writes for the kind (see applyRun).
func skipLabel(kind string) string {
	switch kind {
	case KindCertificate:
		return "Certificate"
	case KindDNSCredential:
		return "DNS credential"
	case KindAccessList:
		return "Access list"
	case KindChannel:
		return "Channel"
	case KindAllowList:
		return "Allow list"
	case KindRules:
		return "Rules"
	case KindFleetBlocks:
		return "Fleet blocks"
	}
	return ""
}

// usedKind reports whether hosts use objects of the kind (only those copies report UsedBy).
func usedKind(kind string) bool { return kind == KindCertificate || kind == KindAccessList }

// Shares returns the share choice and per-instance state of every object (controller role only). The state comes from
// the last reconcile of each instance.
func (s *Service) Shares(ctx context.Context, objs []ShareObject) ([]ShareView, error) {
	c, err := s.needController(ctx)
	if err != nil {
		return nil, err
	}
	return s.views(ctx, c, objs, nil)
}

// RequireController returns ErrWrongRole unless this instance is a controller.
func (s *Service) RequireController(ctx context.Context) error {
	_, err := s.needController(ctx)
	return err
}

// views builds the views of objs; override replaces the stored row of its object.
func (s *Service) views(ctx context.Context, c *Controller, objs []ShareObject, override *fleetstore.Share) ([]ShareView, error) {
	rows, err := s.o.Repo.ListShares(ctx)
	if err != nil {
		return nil, err
	}
	byKey := map[[2]string]*fleetstore.Share{}
	for i := range rows {
		byKey[[2]string{rows[i].Kind, rows[i].ObjectID}] = &rows[i]
	}
	if override != nil {
		byKey[[2]string{override.Kind, override.ObjectID}] = override
	}
	insts, err := s.o.Repo.ListInstances(ctx) // by priority, then name
	if err != nil {
		return nil, err
	}
	type instState struct {
		online  bool
		copies  map[[2]string]CopyState
		skipped []string
	}
	states := make([]instState, len(insts))
	for i, inst := range insts {
		st, compatible, _, _ := c.Lookup(inst.ID) // compatible: connected with a version that gets the shares
		cs, _ := c.CopyStates(inst.ID)
		m := make(map[[2]string]CopyState, len(cs))
		for _, cp := range cs {
			m[[2]string{cp.Kind, cp.OriginID}] = cp
		}
		states[i] = instState{online: compatible, copies: m, skipped: st.Skipped}
	}
	out := make([]ShareView, 0, len(objs))
	for _, o := range objs {
		row := byKey[[2]string{o.Kind, o.ID}]
		v := shareView(o, row)
		for i, st := range insts {
			is := ShareInstanceStatus{InstanceID: st.ID, Name: st.Name, UsedBy: []string{}}
			cp, have := states[i].copies[[2]string{o.Kind, o.ID}]
			if have && cp.UsedBy != nil {
				is.UsedBy = slices.Clone(cp.UsedBy)
			}
			prefix := fmt.Sprintf("%s %q: ", skipLabel(o.Kind), o.Name)
			if o.Kind == KindFleetBlocks {
				prefix = skipLabel(o.Kind) + ": " // there is one fleet blocks object; its texts name none
			}
			var reason string
			for _, t := range states[i].skipped {
				if r, ok := strings.CutPrefix(t, prefix); ok {
					reason = r
					break
				}
				if o.Kind == KindFleetBlocks && strings.HasSuffix(t, notAppliedSuffix) {
					reason = t
				}
			}
			switch {
			case !SharedWith(row, o.Kind, st.ID):
				is.Status = ShareNotShared
			case !states[i].online:
				is.Status = ShareOffline
			case !o.Shareable:
				is.Status, is.Reason = ShareSkipped, "Only DNS-01 or uploaded certificates can be shared."
			case have && reason != "" && !appliedWithNote(reason):
				// the instance listed the item as skipped (an update failed): the copy is outdated
				is.Status, is.Reason = ShareSkipped, reason
			case have:
				is.Status, is.Reason, is.CopyID = ShareCopied, reason, cp.LocalID
			case reason != "":
				is.Status, is.Reason = ShareSkipped, reason
			default:
				is.Status = SharePending
			}
			v.Status = append(v.Status, is)
		}
		out = append(out, v)
	}
	return out, nil
}

// appliedWithNote reports whether a skip text only notes a deviation of an applied copy (kept name, missing hosts or
// channels, nginx not reloaded); the copy itself is current.
func appliedWithNote(reason string) bool {
	return strings.HasPrefix(reason, "keeps the name ") || strings.HasPrefix(reason, "applied without ") ||
		strings.HasPrefix(reason, "saved, but ") || strings.HasSuffix(reason, notAppliedSuffix)
}

func shareView(o ShareObject, row *fleetstore.Share) ShareView {
	v := ShareView{ShareObject: o, Mode: defaultMode(o.Kind), Instances: []string{}, Status: []ShareInstanceStatus{}}
	if row != nil {
		v.Mode = row.Mode
		if row.Mode == ShareSelected {
			v.Instances = slices.Clone(row.Instances)
		}
	}
	return v
}

// UpdateShare stores the share choice of the object (controller role only). instances is allowed only with mode
// selected and must name known instances. Narrowing the share away from an instance whose copy a host there uses is a
// *ShareInUseError (the instance is asked now when it is online, else its last reported state counts; an instance
// with unknown state does not block). A dry run checks everything and saves nothing.
func (s *Service) UpdateShare(ctx context.Context, actor authz.Principal, obj ShareObject, mode string, instances []string, dry bool) (ShareView, error) {
	c, err := s.needController(ctx)
	if err != nil {
		return ShareView{}, err
	}
	switch mode {
	case ShareNone, ShareAll, ShareSelected:
	default:
		return ShareView{}, fmt.Errorf("%w: mode must be none, all or selected", ErrShareInvalid)
	}
	if mode != ShareSelected && len(instances) > 0 {
		return ShareView{}, fmt.Errorf("%w: instances are allowed only with mode selected", ErrShareInvalid)
	}
	if mode != ShareNone && !obj.Shareable {
		return ShareView{}, ErrNotShareable
	}
	list, err := s.o.Repo.ListInstances(ctx)
	if err != nil {
		return ShareView{}, err
	}
	names := make(map[string]string, len(list))
	for _, i := range list {
		names[i.ID] = i.Name
	}
	sel := []string{}
	for _, id := range instances {
		if _, ok := names[id]; !ok {
			return ShareView{}, fmt.Errorf("%w: unknown instance %q", ErrShareInvalid, cut(id, 64))
		}
		if !slices.Contains(sel, id) {
			sel = append(sel, id)
		}
	}

	s.shareMu.Lock()
	defer s.shareMu.Unlock()
	old, ok, err := s.o.Repo.GetShare(ctx, obj.Kind, obj.ID)
	if err != nil {
		return ShareView{}, err
	}
	var oldRow *fleetstore.Share
	if ok {
		oldRow = &old
	}
	next := fleetstore.Share{Kind: obj.Kind, ObjectID: obj.ID, Mode: mode, Instances: sel}
	var removed []fleetstore.Instance
	for _, i := range list {
		if SharedWith(oldRow, obj.Kind, i.ID) && !SharedWith(&next, obj.Kind, i.ID) {
			removed = append(removed, i)
		}
	}
	if err := c.checkInUse(ctx, obj.Kind, obj.ID, removed); err != nil {
		return ShareView{}, err
	}
	if !dry {
		if err := s.o.Repo.PutShare(ctx, next); err != nil {
			return ShareView{}, err
		}
		s.SharesChanged()
		instNames := []string{}
		for _, id := range sel {
			instNames = append(instNames, names[id])
		}
		if s.o.Audit != nil {
			_ = s.o.Audit.Record(ctx, actor, auditIP(ctx), "fleet.share_updated", obj.Kind, obj.ID, map[string]any{
				"kind": obj.Kind, "name": obj.Name, "mode": mode, "instances": instNames,
			})
		}
	}
	v, err := s.views(ctx, c, []ShareObject{obj}, &next)
	if err != nil {
		return ShareView{}, err
	}
	return v[0], nil
}

// ShareDeleteGuard is the delete guard of the certs and proxy services on the controller: deleting a shared
// certificate or access list whose copy a host on an instance uses is a *ShareInUseError. It is nil for the fleet
// apply, on an instance (any role but controller) and for objects hosts do not use.
func (s *Service) ShareDeleteGuard(ctx context.Context, kind, id string) error {
	if fleetapply.IsApply(ctx) || s.o.Controller == nil || !usedKind(kind) {
		return nil
	}
	role, err := s.o.Repo.Role(ctx)
	if err != nil {
		return err
	}
	if role != RoleController {
		return nil
	}
	row, ok, err := s.o.Repo.GetShare(ctx, kind, id)
	if err != nil {
		return err
	}
	var r *fleetstore.Share
	if ok {
		r = &row
	}
	list, err := s.o.Repo.ListInstances(ctx)
	if err != nil {
		return err
	}
	var shared []fleetstore.Instance
	for _, i := range list {
		if SharedWith(r, kind, i.ID) {
			shared = append(shared, i)
		}
	}
	return s.o.Controller.checkInUse(ctx, kind, id, shared)
}

// ForgetShare removes the share row of a deleted object.
func (s *Service) ForgetShare(ctx context.Context, kind, id string) error {
	return s.o.Repo.DeleteShare(ctx, kind, id)
}

// checkInUse returns a *ShareInUseError for the first instance (in list order) whose copy of the object a host uses.
// Online instances are asked now (in parallel, at most inUseTimeout); for the others, and when the question fails,
// the state of their last reconcile counts. An instance without a known state does not block. It holds no lock
// of the certs or proxy service.
func (c *Controller) checkInUse(ctx context.Context, kind, id string, insts []fleetstore.Instance) error {
	if !usedKind(kind) || len(insts) == 0 {
		return nil
	}
	used := make([][]string, len(insts))
	var wg sync.WaitGroup
	for i, inst := range insts {
		wg.Go(func() {
			for _, cp := range c.freshCopies(ctx, inst.ID) {
				if cp.Kind == kind && cp.OriginID == id {
					used[i] = cp.UsedBy
				}
			}
		})
	}
	wg.Wait()
	for i, inst := range insts {
		if len(used[i]) > 0 {
			return &ShareInUseError{Instance: inst.Name, Host: used[i][0]}
		}
	}
	return nil
}

// freshCopies returns the copies of the instance: asked now when it is connected (at most inUseTimeout), else (or
// when that fails) those of its last reconcile; nil when its state is unknown.
func (c *Controller) freshCopies(ctx context.Context, id string) []CopyState {
	qctx, cancel := context.WithTimeout(ctx, inUseTimeout)
	defer cancel()
	var st sharesState
	err := c.sharesCall(qctx, id, "GET", nil, &st, false)
	if err == nil {
		return st.Copies
	}
	if !errors.Is(err, ErrInstanceOffline) && !errors.Is(err, ErrNotFound) {
		c.o.Log.Warn("fleet: read the shared copies of an instance; using its last state", "instance", id, "error", err)
	}
	cs, _ := c.CopyStates(id)
	return cs
}
