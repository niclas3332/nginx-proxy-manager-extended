package fleet

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

// Uptime checks from several locations: the controller pushes the definitions of its monitors whose Check from
// includes an instance as share kind uptime_probe (internal, no share choice: it follows the monitor). The instance
// holds them in memory only (with the secret header values and basic auth passwords) and runs them while a controller
// connection is up; the results come back as notice lines probe_results. A probe is applied only when the fleet token
// holds uptime:write on all resources.

// KindProbe is the copy kind of a monitor definition the instance checks for the controller (memory only).
const KindProbe = "uptime_probe"

const (
	probeCheckTimeout = 15 * time.Second
	maxProbeCheckBody = 1 << 10
	probeQueue        = 16 // result batches waiting for the uptime service per connection

	// noProbeRight is the reason of probes an instance does not run because of the fleet token's rights.
	noProbeRight = "The controller's rights on this instance do not include uptime:write."
	// probeSkipLabel starts the skip text of one probe; probeRightSkip is the one text of an instance without the right.
	probeSkipLabel = "Uptime check"
	probeRightSkip = "Uptime checks from this instance: " + noProbeRight
	// probeOutdated is the reason of a probe an instance neither holds nor names (it runs an npme without this).
	probeOutdated = "This instance runs an npme version that does not check for other instances."
)

// SharedProbe is a monitor definition of the controller for one instance, with its secrets.
type SharedProbe struct {
	OriginID string          `json:"origin_id"`
	Def      uptime.ProbeDef `json:"def"`
	Hash     string          `json:"hash"`
}

func (p SharedProbe) hash(key []byte) string { p.Hash = ""; return hashKeyed(key, p) }

// ProbeTarget gets every probe definition the instance holds after each change (the uptime remote runner).
type ProbeTarget interface {
	Set(defs []uptime.ProbeDef)
}

// ProbeRunner is the uptime remote runner as the member uses it.
type ProbeRunner interface {
	ProbeTarget
	Pause()
	Resume()
	Results() <-chan []uptime.RemoteResult
	CheckNow(monitorID string) bool
}

// ProbeSink takes the results of the instances on the controller (the uptime service). Its calls may block while the
// uptime writer is busy: the controller calls them without a fleet lock.
type ProbeSink interface {
	ReportRemote(instanceID string, rs []uptime.RemoteResult)
	RemoteGone(instanceID string)
}

// ---- controller ----

// probes returns the probe definitions for the instance (nil without an uptime service).
func (s *shareSource) probes(ctx context.Context, instanceID string) ([]SharedProbe, error) {
	if s.uptime == nil {
		return nil, nil
	}
	defs, err := s.uptime.ProbeDefs(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	out := make([]SharedProbe, 0, len(defs))
	for _, d := range defs {
		p := SharedProbe{OriginID: d.ID, Def: d}
		p.Hash = p.hash(s.notify.hashKey)
		out = append(out, p)
	}
	return out, nil
}

// probeSkips returns, per monitor ID, why the instance does not run a probe of set that its state does not list: the
// skip text it wrote for it, the missing right, or an npme version without remote checks.
func probeSkips(set ShareSet, st sharesState) map[string]string {
	if len(set.Probes) == 0 {
		return nil
	}
	held := map[string]bool{}
	for _, c := range st.Copies {
		if c.Kind == KindProbe {
			held[c.OriginID] = true
		}
	}
	noRight := slices.Contains(st.Skipped, probeRightSkip)
	out := map[string]string{}
	for _, p := range set.Probes {
		if held[p.OriginID] {
			continue
		}
		why := probeOutdated
		if noRight {
			why = noProbeRight
		} else {
			prefix := fmt.Sprintf("%s %q: ", probeSkipLabel, p.Def.Name)
			for _, t := range st.Skipped {
				if r, ok := strings.CutPrefix(t, prefix); ok {
					why = r
					break
				}
			}
		}
		out[p.OriginID] = why
	}
	return out
}

// ProbeNow asks every listed instance that is connected with a compatible version to run its probe of the monitor
// at once (the manual check of a monitor that checks from several locations). It does not wait; the results come back
// on the notice channel.
func (c *Controller) ProbeNow(monitorID string, instanceIDs []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.running {
		return
	}
	ctx := c.runCtx
	for _, id := range instanceIDs {
		w := c.workers[id]
		if w == nil || w.conn == nil || !w.compatible {
			continue
		}
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			if err := c.probeNowOnce(ctx, id, monitorID); err != nil && ctx.Err() == nil {
				c.o.Log.Debug("fleet: ask an instance to check now", "instance", id, "error", err)
			}
		}()
	}
}

func (c *Controller) probeNowOnce(ctx context.Context, id, monitorID string) error {
	body, err := json.Marshal(probeCheckBody{MonitorID: monitorID})
	if err != nil {
		return err
	}
	pctx, cancel := context.WithTimeout(ctx, probeCheckTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodPost, "http://fleet/fleet/probes/check", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(pctx, id, req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// reportProbes hands the result batches of one connection to the uptime service until ctx ends. It runs on its own
// goroutine without a fleet lock: the uptime service may block while its writer is busy.
func (c *Controller) reportProbes(ctx context.Context, id string, ch <-chan []uptime.RemoteResult) {
	for {
		select {
		case <-ctx.Done():
			return
		case rs := <-ch:
			c.o.Probes.ReportRemote(id, rs)
		}
	}
}

// probesGone marks the locations of the instance unknown (it disconnected or runs another version).
func (c *Controller) probesGone(id string) {
	if c.o.Probes != nil {
		c.o.Probes.RemoteGone(id)
	}
}

// ---- managed instance ----

// probeCopy is a probe definition the instance holds (memory only).
type probeCopy struct {
	def  uptime.ProbeDef
	hash string
}

// setCanProbe sets the rights check of the probes when the options have none (NewMember: the fleet token).
func (a *ShareApplier) setCanProbe(fn func(ctx context.Context) bool) {
	a.probeMu.Lock()
	if a.canProbe == nil {
		a.canProbe = fn
	}
	a.probeMu.Unlock()
}

func (a *ShareApplier) probeAllowed(ctx context.Context) bool {
	a.probeMu.Lock()
	fn := a.canProbe
	a.probeMu.Unlock()
	return fn != nil && fn(ctx)
}

// pushProbesLocked hands every held definition to the runner. a.probeMu is held.
func (a *ShareApplier) pushProbesLocked() {
	if a.o.Probes == nil {
		return
	}
	defs := make([]uptime.ProbeDef, 0, len(a.probes))
	for _, p := range a.probes {
		defs = append(defs, p.def)
	}
	slices.SortFunc(defs, func(x, y uptime.ProbeDef) int { return cmp.Compare(x.ID, y.ID) })
	a.o.Probes.Set(defs)
}

// deleteProbes removes the probe copies of del (the controller no longer asks for them).
func (a *ShareApplier) deleteProbes(del []CopyRef) {
	a.probeMu.Lock()
	defer a.probeMu.Unlock()
	n := len(a.probes)
	for _, ref := range del {
		if ref.Kind == KindProbe {
			delete(a.probes, ref.OriginID)
		}
	}
	if len(a.probes) != n {
		a.pushProbesLocked()
	}
}

// applyProbes stores the probe definitions of set and hands them to the runner. Without uptime:write on all resources
// every probe is dropped and one skip text names the reason; an invalid definition is skipped with its validation text
// (never a value) and an old copy of it is dropped.
func (a *ShareApplier) applyProbes(ctx context.Context, probes []SharedProbe) []string {
	if a.o.Probes == nil {
		return nil
	}
	a.probeMu.Lock()
	had := len(a.probes) > 0
	a.probeMu.Unlock()
	if len(probes) == 0 && !had {
		return nil
	}
	allowed := a.probeAllowed(ctx)
	a.probeMu.Lock()
	defer a.probeMu.Unlock()
	if !allowed {
		if len(a.probes) > 0 {
			a.probes = map[string]probeCopy{}
			a.pushProbesLocked()
		}
		return []string{probeRightSkip}
	}
	var skipped []string
	for _, p := range probes {
		_, err := p.Def.Monitor()
		if err == nil && p.Def.ID != p.OriginID {
			err = fmt.Errorf("the definition does not match its monitor")
		}
		if err != nil {
			delete(a.probes, p.OriginID)
			skipped = append(skipped, fmt.Sprintf("%s %q: %s", probeSkipLabel, p.Def.Name, cut(err.Error(), 200)))
			continue
		}
		a.probes[p.OriginID] = probeCopy{def: p.Def, hash: p.Hash}
	}
	a.pushProbesLocked()
	return skipped
}

// recheckProbes drops every probe when the fleet token no longer holds uptime:write (new rights); the skip text
// names the reason until the next apply.
func (a *ShareApplier) recheckProbes(ctx context.Context) {
	if a.o.Probes == nil || a.probeAllowed(ctx) {
		return
	}
	a.probeMu.Lock()
	n := len(a.probes)
	a.probes = map[string]probeCopy{}
	if n > 0 {
		a.pushProbesLocked()
	}
	a.probeMu.Unlock()
	if n > 0 {
		a.stateMu.Lock()
		a.skipped = append(slices.Clone(a.skipped), probeRightSkip)
		a.stateMu.Unlock()
	}
}

// dropProbes forgets every probe (the controller was removed).
func (a *ShareApplier) dropProbes() {
	a.probeMu.Lock()
	defer a.probeMu.Unlock()
	a.probes = map[string]probeCopy{}
	if a.o.Probes != nil {
		a.o.Probes.Set(nil)
	}
}

// probeStates returns the probe copies (kind, monitor ID, hash).
func (a *ShareApplier) probeStates() []CopyState {
	a.probeMu.Lock()
	defer a.probeMu.Unlock()
	out := make([]CopyState, 0, len(a.probes))
	for id, p := range a.probes {
		out = append(out, CopyState{Kind: KindProbe, OriginID: id, Hash: p.hash})
	}
	return out
}

// holdsGlobal reports whether the fleet token holds scope on all resources.
func (m *Member) holdsGlobal(ctx context.Context, scope authz.Scope) bool {
	m.mu.Lock()
	mem := m.mem
	m.mu.Unlock()
	if mem == nil || m.o.Tokens == nil {
		return false
	}
	p, err := m.o.Tokens.PrincipalFor(ctx, mem.TokenID, "fleet")
	if err != nil {
		return false
	}
	return slices.Contains(authz.GlobalScopes(p), scope)
}

type probeCheckBody struct {
	MonitorID string `json:"monitor_id"`
}

// probeCheck is POST /fleet/probes/check: run the probe of the monitor at once (204; 404 when it is not held).
func (m *Member) probeCheck(w http.ResponseWriter, r *http.Request) {
	var in probeCheckBody
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxProbeCheckBody))
	if err == nil {
		err = json.Unmarshal(body, &in)
	}
	if err != nil || in.MonitorID == "" {
		writeProblem(w, http.StatusUnprocessableEntity, "invalid_input", "Invalid check body.", "")
		return
	}
	if !m.o.Probes.CheckNow(in.MonitorID) {
		writeProblem(w, http.StatusNotFound, "not_found", "This instance does not check this monitor.", "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// setProbesRunning resumes the runner while a controller connection is up and pauses it when the last one ended.
// m.mu is held.
func (m *Member) setProbesRunningLocked() {
	if m.o.Probes == nil {
		return
	}
	if len(m.ctrlConns) > 0 {
		m.o.Probes.Resume()
	} else {
		m.o.Probes.Pause()
	}
}

// splitResults cuts rs into parts whose notice line stays within maxNoticeLine.
func splitResults(rs []uptime.RemoteResult) [][]uptime.RemoteResult {
	b, err := json.Marshal(Notice{Type: NoticeProbeResults, Results: rs})
	if err == nil && len(b) < maxNoticeLine {
		return [][]uptime.RemoteResult{rs}
	}
	if len(rs) <= 1 {
		return nil // one result never gets this large (its texts are cut); dropped
	}
	h := len(rs) / 2
	return append(splitResults(rs[:h]), splitResults(rs[h:])...)
}
