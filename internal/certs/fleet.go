package certs

import (
	"context"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
)

// Fleet copies: a certificate or DNS credential copied from the fleet controller is read-only here. Update, delete and
// renew of a copy (and an Import that updates a copied credential) answer fleetapply.ErrManaged unless ctx is the
// fleet apply (fleetapply.WithApply / WithCommit). Create, update and delete run fleetapply.Commit inside their write
// transaction, after the object's own write. A DNS credential test of a copy is allowed: it only stores the check.
// Copies have source custom, so the renewal worker never orders them.

// SetManagedCheck sets fn, which reports whether a certificate (kind fleetapply.KindCertificate) or DNS credential
// (fleetapply.KindDNSCredential) is a copy of the fleet controller. It is never called while a transaction of this
// service is open, but may be called while s.mu is held (Import), so fn must not call into this service.
func (s *Service) SetManagedCheck(fn func(ctx context.Context, kind, id string) bool) {
	s.fleetMu.Lock()
	s.managed = fn
	s.fleetMu.Unlock()
}

// SetDeleteGuard sets fn, called before a certificate or DNS credential is deleted (also on dry runs, also for the
// fleet apply), outside any lock and transaction of this service. A non-nil error ends the delete and is returned as
// it is.
func (s *Service) SetDeleteGuard(fn func(ctx context.Context, kind, id string) error) {
	s.fleetMu.Lock()
	s.deleteGuard = fn
	s.fleetMu.Unlock()
}

// FleetManaged reports whether the certificate or DNS credential is a copy shared by the fleet controller.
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

// SetOnShareChange sets fn, called without a lock of the service after every committed write of a certificate or DNS
// credential (create, update, delete, renew request, import) and after an order or renewal ended. The fleet
// controller uses it to send shared objects again. fn must not block. nil removes it.
func (s *Service) SetOnShareChange(fn func()) {
	if fn == nil {
		s.onShareChange.Store(nil)
		return
	}
	s.onShareChange.Store(&fn)
}

func (s *Service) shareChanged() {
	if fn := s.onShareChange.Load(); fn != nil {
		(*fn)()
	}
}
