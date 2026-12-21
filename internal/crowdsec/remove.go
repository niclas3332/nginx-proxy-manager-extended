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
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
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

// Never-ban removal (F6 goal 4): a ban or captcha decision of exactly one address (scope ip) that the never-ban set
// protects as an own address (allow list, resolved hostname entries, automatic fleet addresses; never proxy profiles
// or private ranges, which stay skipped as protected) is deleted at the LAPI by value, so the
// firewall bouncers of the same LAPI drop it too. Ranges are never deleted, only skipped. Step queues the decisions
// (never blocks), RunProtected deletes them outside the service lock, at most once per address per 5 minutes.

const (
	protectedQueueSize = 1024
	protectedThrottle  = 5 * time.Minute
	maxProtectedSeen   = 10000
)

// protectedActor is the audit actor of a removal.
var protectedActor = authz.Principal{Kind: authz.PrincipalSystem, Label: "CrowdSec never-ban removal"}

// protectedDecision is a current decision of a never-banned address.
type protectedDecision struct {
	id                      int64
	addr                    netip.Addr
	value, scenario, origin string
}

// protectedReq are the decisions of one address to delete.
type protectedReq struct {
	addr netip.Addr
	decs []protectedDecision
}

type protectedState struct {
	queue chan protectedReq

	mu        sync.Mutex
	last      map[netip.Addr]time.Time // last queued delete per address (throttle)
	hours     map[int64]int            // unix hour → decisions removed
	lastError string
}

func newProtectedState() protectedState {
	return protectedState{queue: make(chan protectedReq, protectedQueueSize), last: map[netip.Addr]time.Time{}, hours: map[int64]int{}}
}

// status returns the removals of the last 24 hours and the last error ("" while the removal is off).
func (p *protectedState) status(now time.Time, on bool) (int, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	h := now.Unix() / 3600
	n := 0
	for k, v := range p.hours {
		if k > h-24 {
			n += v
		}
	}
	if !on {
		return n, ""
	}
	return n, p.lastError
}

// take reports whether a delete of a may be queued now (none within the throttle) and records it. Entries older than
// the throttle are pruned when the map is full; a full map of recent entries refuses a.
func (p *protectedState) take(a netip.Addr, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t, ok := p.last[a]; ok && now.Sub(t) < protectedThrottle {
		return false
	}
	if _, ok := p.last[a]; !ok && len(p.last) >= maxProtectedSeen {
		for k, t := range p.last {
			if now.Sub(t) >= protectedThrottle {
				delete(p.last, k)
			}
		}
		if len(p.last) >= maxProtectedSeen {
			return false
		}
	}
	p.last[a] = now
	return true
}

// queueProtected queues the deletes of list, one request per address that is not throttled. It never blocks: a full
// queue drops the request (its address is tried again at a later step).
func (s *Service) queueProtected(list []protectedDecision, now time.Time) {
	if len(list) == 0 {
		return
	}
	by := map[netip.Addr][]protectedDecision{}
	var order []netip.Addr
	for _, d := range list {
		if !s.ownAddr(d.addr) { // proxy profiles and private ranges stay skipped as protected, never deleted at the LAPI
			continue
		}
		if _, ok := by[d.addr]; !ok {
			order = append(order, d.addr)
		}
		by[d.addr] = append(by[d.addr], d)
	}
	for _, a := range order {
		if !s.prot.take(a, now) {
			continue
		}
		select {
		case s.prot.queue <- protectedReq{addr: a, decs: by[a]}:
		default:
			s.prot.mu.Lock()
			delete(s.prot.last, a)
			s.prot.mu.Unlock()
		}
	}
}

// RunProtected deletes the queued decisions of never-banned addresses until ctx ends.
func (s *Service) RunProtected(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-s.prot.queue:
			s.removeProtected(ctx, r)
		}
	}
}

// removeProtected deletes every value of r at the LAPI with the machine login (DELETE /v1/decisions?value=). It checks
// again that the removal is on and that the address is still never banned. A failure sets protected_error; the
// address is tried again at a step after the throttle.
func (s *Service) removeProtected(ctx context.Context, r protectedReq) {
	s.mu.Lock()
	on := s.machineOnLocked() && s.set.RemoveProtected
	s.mu.Unlock()
	if !on || builtinProtected(r.addr) || s.blockable(r.addr) || !s.ownAddr(r.addr) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()
	done := map[string]bool{}
	for _, d := range r.decs {
		if done[d.value] {
			continue
		}
		done[d.value] = true
		n := 0
		err := s.withMachine(ctx, func(c *Client, token string) error {
			var err error
			n, err = c.DeleteDecisions(ctx, token, d.value)
			return err
		})
		if err != nil {
			if ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
				return // shutdown
			}
			class := ErrorClass(err)
			s.prot.mu.Lock()
			if s.prot.lastError != class {
				s.log.Warn("crowdsec: deleting a decision of a never-banned address failed; retrying in 5 minutes", "error", class)
			}
			s.prot.lastError = class
			s.prot.mu.Unlock()
			return
		}
		var ids []int64
		s.mu.Lock()
		for id, x := range s.tab.byID {
			if x.d.Value == d.value {
				s.markRemovedLocked(id)
				ids = append(ids, id)
			}
		}
		s.mu.Unlock()
		s.recordRemoved(ids)
		s.prot.mu.Lock()
		s.prot.lastError = ""
		if n > 0 {
			h := s.now().Unix() / 3600
			s.prot.hours[h] += n
			for k := range s.prot.hours {
				if k <= h-24 {
					delete(s.prot.hours, k)
				}
			}
		}
		s.prot.mu.Unlock()
		if n > 0 && s.o.Audit != nil {
			if err := s.o.Audit.Record(context.WithoutCancel(ctx), protectedActor, "local", "crowdsec.decision_removed_protected",
				"crowdsec_decision", strconv.FormatInt(d.id, 10), map[string]any{"value": d.value, "scenario": d.scenario, "origin": d.origin}); err != nil {
				s.log.Error("writing audit entry failed", "action", "crowdsec.decision_removed_protected", "error", err)
			}
		}
	}
	s.signal()
}
