package proxy

import (
	"context"
	"errors"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
)

// Fleet copies: an access list copied from the fleet controller is read-only here. Update and delete of a copy (and an
// ImportBatch that updates one) answer fleetapply.ErrManaged unless ctx is the fleet apply (fleetapply.WithApply /
// WithCommit). Create, update and delete of an access list run fleetapply.Commit inside their write transaction, after
// the list's own write.

// SetManagedCheck sets fn, which reports whether an access list (kind fleetapply.KindAccessList) is a copy of the fleet
// controller. It is never called while a transaction is open or s.mu is held; ImportBatch calls it while the certs
// service holds its mutex (certs.Service.Import), so fn must not call into the certs or proxy service.
func (s *Service) SetManagedCheck(fn func(ctx context.Context, kind, id string) bool) {
	s.fleetMu.Lock()
	s.managed = fn
	s.fleetMu.Unlock()
}

// SetDeleteGuard sets fn, called before an access list is deleted (also on dry runs, also for the fleet apply),
// outside s.mu and any transaction. A non-nil error ends the delete and is returned as it is.
func (s *Service) SetDeleteGuard(fn func(ctx context.Context, kind, id string) error) {
	s.fleetMu.Lock()
	s.deleteGuard = fn
	s.fleetMu.Unlock()
}

// FleetManaged reports whether the access list is a copy shared by the fleet controller.
func (s *Service) FleetManaged(ctx context.Context, kind, id string) bool {
	s.fleetMu.RLock()
	fn := s.managed
	s.fleetMu.RUnlock()
	return fn != nil && fn(ctx, kind, id)
}

// guardFleet refuses changes of a copied object unless ctx is the fleet apply.
func (s *Service) guardFleet(ctx context.Context, kind, id string) error {
	if !fleetapply.IsApply(ctx) && s.FleetManaged(ctx, kind, id) {
		return fleetapply.ErrManaged
	}
	return nil
}

// guardDelete is guardFleet, then the delete guard.
func (s *Service) guardDelete(ctx context.Context, kind, id string) error {
	if err := s.guardFleet(ctx, kind, id); err != nil {
		return err
	}
	s.fleetMu.RLock()
	fn := s.deleteGuard
	s.fleetMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(ctx, kind, id)
}

// SetOnShareChange sets fn, called without s.mu after every committed write of an access list (create, update,
// delete, an ImportBatch with access lists). The fleet controller uses it to send shared objects again. fn must not
// block. nil removes it.
func (s *Service) SetOnShareChange(fn func()) {
	s.fleetMu.Lock()
	s.onShareChange = fn
	s.fleetMu.Unlock()
}

// shareChanged calls the share change hook when err says the write was committed (nil or ErrActivateFailed).
func (s *Service) shareChanged(dryRun bool, err error) {
	if dryRun || (err != nil && !errors.Is(err, ErrActivateFailed)) {
		return
	}
	s.fleetMu.RLock()
	fn := s.onShareChange
	s.fleetMu.RUnlock()
	if fn != nil {
		fn()
	}
}
