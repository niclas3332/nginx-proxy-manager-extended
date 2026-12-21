package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Removing CrowdSec blocks from npme: with the machine login (the watcher JWT of the alert push) npme deletes decisions
// at the LAPI like cscli does: DELETE /v1/decisions/{id} for one decision, DELETE /v1/decisions?value=<v> for every
// current decision whose value is exactly v. Both answer {"nbDeleted":"<n>"}. The deletion reaches every bouncer of
// the LAPI; npme's own block goes away at its next step, which the delete starts at once.

// ErrMachineRequired: removing a decision needs machine_id and machine_password.
var ErrMachineRequired = errors.New("crowdsec: removing a decision needs the machine login")

// ErrDecisionNotFound: the decision is not in npme's current list.
var ErrDecisionNotFound = errors.New("crowdsec: decision not found")

// ErrDecisionUnknown: the LAPI deleted nothing for the ID (nbDeleted 0, 404, or its 500 "decision with id … doesn't
// exist", which it also answers when its database query fails). npme keeps the decision and reloads the full list.
var ErrDecisionUnknown = errors.New("crowdsec: the Local API does not know the decision")

const (
	deleteTimeout  = 15 * time.Second
	maxDeleteBytes = 64 << 10
)

// machineOnLocked reports whether CrowdSec is on with machine credentials. The caller holds s.mu.
func (s *Service) machineOnLocked() bool {
	return s.set.Enabled && s.set.MachineID != "" && s.sec.machinePassword != ""
}

// markRemovedLocked hides decision id from List until the Run goroutine drops it from the table. The caller holds s.mu.
func (s *Service) markRemovedLocked(id int64) {
	if s.removed == nil {
		s.removed = map[int64]struct{}{}
	}
	s.removed[id] = struct{}{}
}

// DeleteDecision deletes the current decision id at the LAPI with the machine login and returns it as it was listed.
// ErrDisabled while CrowdSec is off, ErrMachineRequired without machine credentials, ErrDecisionNotFound when the
// decision is not listed, ErrDecisionUnknown when the LAPI deleted nothing; other errors are LAPI errors (see
// ErrorClass). dryRun runs the checks without a request.
func (s *Service) DeleteDecision(ctx context.Context, id int64, dryRun bool) (DecisionView, error) {
	s.mu.Lock()
	enabled, machine := s.set.Enabled, s.machineOnLocked()
	x := s.tab.byID[id]
	_, gone := s.removed[id]
	var view DecisionView
	if x != nil {
		view = DecisionView{ID: id, Type: x.d.Type, Origin: x.d.Origin, Scenario: x.d.Scenario, Scope: x.d.Scope, Value: x.d.Value,
			Until: x.until.UnixMilli(), Applied: x.skip == "", SkipReason: x.skip}
	}
	s.mu.Unlock()
	switch {
	case !enabled:
		return DecisionView{}, ErrDisabled
	case !machine:
		return DecisionView{}, ErrMachineRequired
	case x == nil || gone:
		return DecisionView{}, ErrDecisionNotFound
	case dryRun:
		return view, nil
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()
	n := 0
	err := s.withMachine(ctx, func(c *Client, token string) error {
		var err error
		n, err = c.DeleteDecision(ctx, token, id)
		return err
	})
	if err == nil && n == 0 {
		err = ErrDecisionUnknown
	}
	if errors.Is(err, ErrDecisionUnknown) {
		// The LAPI's answer cannot tell an unknown ID from a failed database query, so the decision is not dropped
		// here (that would end a block the LAPI may still have); a full sync makes the LAPI's list the truth.
		s.mu.Lock()
		s.force = true
		s.mu.Unlock()
		s.signal()
		return DecisionView{}, err
	}
	if err != nil {
		return DecisionView{}, err
	}
	s.mu.Lock()
	s.markRemovedLocked(id)
	s.mu.Unlock()
	s.recordRemoved([]int64{id})
	s.signal()
	return view, nil
}

// Unblocked frees target after npme unblocked it: queued alert pushes of target are dropped and, with the machine
// login, every LAPI decision whose value is exactly target (the address, or the range in CIDR notation) is deleted.
// It returns the number the LAPI deleted. ErrDisabled while CrowdSec is off; ErrMachineRequired without machine
// credentials while the current list holds a decision of exactly target (without one there is nothing to remove);
// other errors are LAPI errors.
func (s *Service) Unblocked(ctx context.Context, target netip.Prefix) (int, error) {
	if !target.IsValid() {
		return 0, nil
	}
	inflight := s.alerts.cancel(target, s.now())
	value := target.String()
	if target.Bits() == target.Addr().BitLen() {
		value = target.Addr().String()
	}
	s.mu.Lock()
	enabled, machine := s.set.Enabled, s.machineOnLocked()
	listed := false
	for id, x := range s.tab.byID {
		if _, gone := s.removed[id]; !gone && x.d.Value == value {
			listed = true
			break
		}
	}
	s.mu.Unlock()
	switch {
	case !enabled:
		return 0, ErrDisabled
	case !machine && listed:
		return 0, ErrMachineRequired
	case !machine:
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()
	n := 0
	del := func() error {
		return s.withMachine(ctx, func(c *Client, token string) error {
			m, err := c.DeleteDecisions(ctx, token, value)
			n += m
			return err
		})
	}
	if err := del(); err != nil {
		return 0, err
	}
	if inflight != nil {
		// an alert of target was being pushed: its decision may reach the LAPI after the delete, so delete once more
		// when that push has ended
		select {
		case <-inflight:
			if err := del(); err != nil {
				return 0, err
			}
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	var ids []int64
	s.mu.Lock()
	for id, x := range s.tab.byID {
		if x.d.Value == value {
			s.markRemovedLocked(id)
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()
	s.recordRemoved(ids)
	s.signal()
	return n, nil
}

// deleteAnswer is the answer of both delete calls; nbDeleted is a string in the LAPI's model (a number is accepted).
type deleteAnswer struct {
	NbDeleted json.RawMessage `json:"nbDeleted"`
}

func (a deleteAnswer) count() (int, error) {
	n, err := strconv.Atoi(strings.Trim(string(a.NbDeleted), `"`))
	if err != nil || n < 0 {
		return 0, errInvalid
	}
	return n, nil
}

// DeleteDecision calls DELETE /v1/decisions/{id} with the machine JWT and returns the number of deleted decisions.
// 401/403 → ErrKeyRejected; 404, or the 500 "decision with id …" of current LAPI versions → ErrDecisionUnknown.
func (c *Client) DeleteDecision(ctx context.Context, token string, id int64) (int, error) {
	var out deleteAnswer
	err := c.send(ctx, http.MethodDelete, "/v1/decisions/"+strconv.FormatInt(id, 10), token, nil, maxDeleteBytes, &out)
	var se *statusError
	if errors.As(err, &se) && (se.code == http.StatusNotFound || (se.code == http.StatusInternalServerError && strings.HasPrefix(se.message, "decision with id "))) {
		return 0, ErrDecisionUnknown
	}
	if err != nil {
		return 0, err
	}
	return out.count()
}

// DeleteDecisions calls DELETE /v1/decisions?value=<value> with the machine JWT: every current decision whose value is
// exactly value (ip= or range= would also delete larger ranges that contain it). It returns the number deleted.
func (c *Client) DeleteDecisions(ctx context.Context, token, value string) (int, error) {
	var out deleteAnswer
	if err := c.send(ctx, http.MethodDelete, "/v1/decisions?value="+url.QueryEscape(value), token, nil, maxDeleteBytes, &out); err != nil {
		return 0, err
	}
	return out.count()
}
