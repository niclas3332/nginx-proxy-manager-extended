package apps

import (
	"context"
	"time"
)

// PHPFPMConfig is phpFPMConfig for the tests in package apps_test.
var PHPFPMConfig = phpFPMConfig

// SetTestTimings shortens the deploy poll, drain and start timeout and the supervisor timings. Call it before Run.
func (s *Service) SetTestTimings(poll, drain, startTimeout time.Duration) {
	s.poll, s.drain, s.startTimeout = poll, drain, startTimeout
	t := defaultTimings()
	t.healthEvery, t.startPoll, t.healthTimeout = 100*time.Millisecond, 20*time.Millisecond, time.Second
	t.backoffMin, t.backoffMax = 50*time.Millisecond, 200*time.Millisecond
	s.supTimings = &t
}

// StoredEnv returns the stored environment of an app with its secret values.
func (s *Service) StoredEnv(ctx context.Context, ref string) ([]EnvVar, error) {
	a, err := s.resolve(ctx, ref)
	return a.Env, err
}
