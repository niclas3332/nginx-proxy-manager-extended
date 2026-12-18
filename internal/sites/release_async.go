package sites

import (
	"context"
	"time"
)

const (
	// keptChecks bounds the remembered async release checks; finished ones are forgotten after checkKeep.
	keptChecks = 200
	checkKeep  = 15 * time.Minute
)

// ReleaseCheck is one "Check now" that runs in the background (StartCheck). Result and Err are set once Running is
// false; Err is an error of the check itself (for example a database error), a failed deploy is Result "failed".
type ReleaseCheck struct {
	ID, SiteID         string
	Running            bool
	StartedAt, EndedAt time.Time
	Result             CheckResult
	Err                error
	done               chan struct{}
}

// Done is closed when the check has ended.
func (c *ReleaseCheck) Done() <-chan struct{} { return c.done }

// StartCheck starts a manual release check ("Check now") that runs on after the request: it is bound to the
// service's Run, not to ctx. The rate limit (ErrRateLimited), the source (ErrNoReleaseSource) and a running check of
// the site (ErrDeployInProgress) are checked before it starts. The returned check is a snapshot; Done tells when it
// ended, CheckStatus returns its outcome.
func (s *Service) StartCheck(ctx context.Context, a Actor, ref string) (ReleaseCheck, error) {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return ReleaseCheck{}, err
	}
	if _, ok, err := s.repo.ReleaseSource(ctx, s.st.DB, site.ID); err != nil || !ok {
		if err == nil {
			err = ErrNoReleaseSource
		}
		return ReleaseCheck{}, err
	}
	if !s.takeManualCheck() {
		return ReleaseCheck{}, ErrRateLimited
	}
	release, err := s.claimCheck(site.ID)
	if err != nil {
		s.refundManualCheck() // nothing was asked: a check of the site runs already
		return ReleaseCheck{}, err
	}
	id, err := newID()
	if err != nil {
		release()
		return ReleaseCheck{}, err
	}
	c := &ReleaseCheck{ID: id, SiteID: site.ID, Running: true, StartedAt: s.stamp(), done: make(chan struct{})}

	s.mu.Lock()
	s.pruneChecksLocked()
	s.asyncChecks[id] = c
	bg := s.runCtx
	s.asyncWG.Add(1)
	snap := *c
	s.mu.Unlock()
	if bg == nil {
		bg = context.Background() // Run has not started (tests)
	}
	go func() {
		defer s.asyncWG.Done()
		res, err := s.runClaimedCheck(bg, a, site.ID, true)
		release()
		s.mu.Lock()
		c.Running, c.EndedAt, c.Result, c.Err = false, s.stamp(), res, err
		s.mu.Unlock()
		close(c.done)
	}()
	return snap, nil
}

// CheckStatus returns the async check id of the site; false when it is unknown or forgotten.
func (s *Service) CheckStatus(siteID, id string) (ReleaseCheck, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.asyncChecks[id]
	if !ok || c.SiteID != siteID {
		return ReleaseCheck{}, false
	}
	return *c, true
}

// pruneChecksLocked forgets finished checks after checkKeep and, above keptChecks, the oldest finished ones. The
// caller holds s.mu.
func (s *Service) pruneChecksLocked() {
	now := s.now()
	var oldest *ReleaseCheck
	for id, c := range s.asyncChecks {
		if c.Running {
			continue
		}
		if now.Sub(c.EndedAt) > checkKeep {
			delete(s.asyncChecks, id)
			continue
		}
		if oldest == nil || c.EndedAt.Before(oldest.EndedAt) {
			oldest = c
		}
	}
	if len(s.asyncChecks) >= keptChecks && oldest != nil {
		delete(s.asyncChecks, oldest.ID)
	}
}
