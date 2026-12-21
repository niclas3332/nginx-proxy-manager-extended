package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// Fleet blocks (F6): a block made on one instance applies on every instance of the fleet. The controller keeps the
// list (table fleet_blocks) and shares it item by item (share kind fleet_blocks, one object, default all; copies of
// kind fleet_block, hash = the end of the block); every instance, the controller too, holds a copy as a scanner block
// (scanner.ApplyFleetBlocks) and applies its own never-block set. Instances report their automatic blocks (notice
// blocks); each becomes a fleet block (Ruling R3).
const (
	// FleetBlocksObject is the object ID of the fleet blocks in share choices (there is only one).
	FleetBlocksObject = "fleet_blocks"
	// FleetBlocksName is the name of the fleet blocks on the Fleet page.
	FleetBlocksName = "Fleet blocks"
	// MaxFleetBlocks bounds the active fleet blocks.
	MaxFleetBlocks = 10000

	// maxBlockReports bounds the reports a member queues for the controller (the oldest are dropped).
	maxBlockReports = 1000
	// maxReportsPerLine bounds the reports of one notice line (it also stays within maxNoticeLine).
	maxReportsPerLine = 100
	// maxReportMS caps the time left of a reported block (an automatic block lasts at most 30 days).
	maxReportMS = int64(30 * 24 * time.Hour / time.Millisecond)
	// defaultBlockExpiry is the period of the controller's expiry of fleet blocks.
	defaultBlockExpiry = 30 * time.Second
	maxBlockPatterns   = 20
	maxBlockText       = 200
)

var (
	// ErrFleetBlocksFull: MaxFleetBlocks fleet blocks are active (the local block of a report stays).
	ErrFleetBlocksFull = errors.New("fleet: 10000 fleet blocks are active")
	// fleetRulesActor makes the fleet blocks of reported automatic blocks.
	fleetRulesActor = authz.Principal{Kind: authz.PrincipalSystem, Label: "fleet rules"}
	// fleetCheckActor ends fleet blocks the controller's never-block set covers.
	fleetCheckActor = authz.Principal{Kind: authz.PrincipalSystem, Label: "fleet never-block check"}
	// blockRuleRe matches the rule of a fleet block: manual, a rule ID or honeypot:<domain>.
	blockRuleRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,299}$`)
)

// SharedBlock is one fleet block as the controller shares it. Blocks carry no secret, so the hash is the decimal end
// of the block (unix ms, 0 = until unblocked) and not keyed.
type SharedBlock struct {
	ID       string   `json:"id"`
	Target   string   `json:"target"`
	Rule     string   `json:"rule"`
	Note     string   `json:"note,omitempty"`
	Patterns []string `json:"patterns,omitempty"`
	Source   string   `json:"source,omitempty"`
	// SourceID is the controller's ID of the source instance ("local" = the controller); empty for a block an admin
	// made and for blocks stored before this field (older controllers send none).
	SourceID  string `json:"source_id,omitempty"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	Hash      string `json:"hash"`
}

// FleetBlockInput is a new fleet block: the address or range (scanner.ParseTarget), the rule (manual or the rule of a
// reported block), a note, the instance that reported it (Source its name, SourceID its instance ID or LocalLiveID for
// the controller; both empty for a block an admin made), its patterns and its end (zero = until unblocked).
type FleetBlockInput struct {
	Target, Rule, Note, Source, SourceID string
	Patterns                             []string
	Until                                time.Time
}

// sharedBlock is the shared form of b.
func sharedBlock(b fleetstore.FleetBlock) SharedBlock {
	return SharedBlock{ID: b.ID, Target: b.Target, Rule: b.Rule, Note: b.Note, Patterns: slices.Clone(b.Patterns), Source: b.Source,
		SourceID: b.SourceID, CreatedAt: b.CreatedAt, ExpiresAt: b.ExpiresAt, Hash: strconv.FormatInt(b.ExpiresAt, 10)}
}

// copyOf is the scanner copy of a shared block; controller is the controller's name (the origin of a block an admin
// made).
func copyOf(b SharedBlock, controller string) scanner.FleetBlockCopy {
	c := scanner.FleetBlockCopy{ID: b.ID, Target: b.Target, Rule: b.Rule, Note: b.Note, Patterns: slices.Clone(b.Patterns),
		Origin: BlockOrigin(b.Source, b.SourceID, b.CreatedAt, controller)}
	if b.ExpiresAt > 0 {
		c.ExpiresAt = time.UnixMilli(b.ExpiresAt).UTC()
	}
	return c
}

// BlockOrigin is the instance that made a fleet block (source, sourceID and createdAt of the fleet block; controller
// is the controller's name): a block an admin made (no source) comes from the controller (LocalLiveID); a block of an
// older controller without a source ID carries only the name.
func BlockOrigin(source, sourceID string, createdAt int64, controller string) *scanner.BlockOrigin {
	o := &scanner.BlockOrigin{InstanceID: sourceID, InstanceName: source}
	if source == "" {
		o.InstanceID, o.InstanceName = LocalLiveID, controller
	}
	if createdAt > 0 {
		o.BlockedAt = time.UnixMilli(createdAt).UTC()
	}
	return o
}

// cleanText cuts s to maxBlockText runes of valid text without NUL.
func cleanText(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
	if utf8.RuneCountInString(s) > maxBlockText {
		s = string([]rune(s)[:maxBlockText])
	}
	return s
}

// checkBlockInput validates in and returns the canonical target. Errors are *hosts.ValidationError.
func checkBlockInput(in FleetBlockInput) (string, error) {
	addr, net, err := scanner.ParseTarget(in.Target)
	if err != nil {
		return "", err
	}
	if !blockRuleRe.MatchString(in.Rule) {
		return "", &hosts.ValidationError{Field: "rule", Reason: "must be manual, a rule ID or honeypot:<domain>"}
	}
	if !utf8.ValidString(in.Note) || strings.ContainsRune(in.Note, 0) || utf8.RuneCountInString(in.Note) > maxBlockText {
		return "", &hosts.ValidationError{Field: "note", Reason: "must be valid text of at most 200 characters"}
	}
	if net.IsValid() {
		return net.String(), nil
	}
	return addr.String(), nil
}

// ---- controller ----

// FleetBlocks returns the fleet blocks of this controller (none on other roles).
func (s *Service) FleetBlocks(ctx context.Context) ([]fleetstore.FleetBlock, error) {
	return s.o.Repo.FleetBlocks(ctx)
}

// FleetBlock returns the active fleet block with the ID when this instance is a controller (false otherwise).
func (s *Service) FleetBlock(ctx context.Context, id string) (fleetstore.FleetBlock, bool, error) {
	if _, err := s.needController(ctx); err != nil {
		if errors.Is(err, ErrWrongRole) {
			return fleetstore.FleetBlock{}, false, nil
		}
		return fleetstore.FleetBlock{}, false, err
	}
	list, err := s.o.Repo.FleetBlocks(ctx)
	if err != nil {
		return fleetstore.FleetBlock{}, false, err
	}
	for _, b := range list {
		if b.ID == id {
			return b, true, nil
		}
	}
	return fleetstore.FleetBlock{}, false, nil
}

// CheckFleetBlock validates a fleet block without storing it (dry run): the role (ErrWrongRole), the input
// (*hosts.ValidationError) and the controller's never-block set (scanner.ErrNotBlockable). It returns the canonical
// target.
func (s *Service) CheckFleetBlock(ctx context.Context, in FleetBlockInput) (string, error) {
	target, err := checkBlockInput(in)
	if err != nil {
		return "", err
	}
	if _, err := s.needController(ctx); err != nil {
		return "", err
	}
	if !s.blockable(target) {
		return "", scanner.ErrNotBlockable
	}
	return target, nil
}

// blockable reports whether the controller's never-block set leaves target blockable (true without a scanner).
func (s *Service) blockable(target string) bool {
	if s.o.Scanner == nil {
		return true
	}
	addr, net, err := scanner.ParseTarget(target)
	if err != nil {
		return false
	}
	if net.IsValid() {
		return s.o.Scanner.BlockableNet(net)
	}
	return s.o.Scanner.Blockable(addr)
}

// CreateFleetBlock stores a fleet block (controller role only, else ErrWrongRole) and applies it on the controller at
// once and on the instances the fleet_blocks share includes at the next sync. A target the controller never blocks is
// scanner.ErrNotBlockable; an active fleet block of the same target is returned with created false; with
// MaxFleetBlocks active blocks it is ErrFleetBlocksFull (logged at most once an hour). Audited as
// scanner.fleet_block_created {target, rule, source, expires_at} (expires_at unix ms, 0 = until unblocked).
func (s *Service) CreateFleetBlock(ctx context.Context, actor authz.Principal, in FleetBlockInput) (fleetstore.FleetBlock, bool, error) {
	target, err := checkBlockInput(in)
	if err != nil {
		return fleetstore.FleetBlock{}, false, err
	}
	s.blockMu.Lock()
	defer s.blockMu.Unlock()
	if _, err := s.needController(ctx); err != nil {
		return fleetstore.FleetBlock{}, false, err
	}
	if !s.blockable(target) {
		return fleetstore.FleetBlock{}, false, scanner.ErrNotBlockable
	}
	now := s.o.Now()
	list, err := s.o.Repo.FleetBlocks(ctx)
	if err != nil {
		return fleetstore.FleetBlock{}, false, err
	}
	active := 0
	for _, b := range list {
		ended := b.ExpiresAt > 0 && b.ExpiresAt <= now.UnixMilli()
		if b.Target == target {
			if !ended {
				return b, false, nil
			}
			if _, err := s.o.Repo.DeleteFleetBlock(ctx, b.ID); err != nil { // ended, not yet expired by Run
				return fleetstore.FleetBlock{}, false, err
			}
			continue
		}
		if !ended {
			active++
		}
	}
	if active >= MaxFleetBlocks {
		if s.o.Scanner != nil {
			s.o.Scanner.FleetBlockSkipped()
		}
		if s.once(&s.lastFullWarn, time.Hour) {
			s.o.Log.Warn("fleet: 10000 fleet blocks are active; more blocks stay local to their instance")
		}
		return fleetstore.FleetBlock{}, false, ErrFleetBlocksFull
	}
	id, err := uuid.NewV7()
	if err != nil {
		return fleetstore.FleetBlock{}, false, err
	}
	b := fleetstore.FleetBlock{ID: id.String(), Target: target, Rule: in.Rule, Note: in.Note, Source: cleanText(in.Source),
		SourceID: in.SourceID, CreatedBy: cleanText(actorLabel(actor)), CreatedAt: now.UnixMilli()}
	for _, p := range in.Patterns {
		if len(b.Patterns) == maxBlockPatterns {
			break
		}
		b.Patterns = append(b.Patterns, cleanText(p))
	}
	if !in.Until.IsZero() {
		b.ExpiresAt = in.Until.UnixMilli()
	}
	if err := s.o.Repo.InsertFleetBlock(ctx, b); err != nil {
		return fleetstore.FleetBlock{}, false, err
	}
	s.applyHere(ctx, []scanner.FleetBlockCopy{copyOf(sharedBlock(b), s.Name(ctx))}, nil)
	s.SharesChanged()
	s.blockAudit(ctx, actor, "scanner.fleet_block_created", b.ID, map[string]any{
		"target": b.Target, "rule": b.Rule, "source": b.Source, "expires_at": b.ExpiresAt,
	})
	return b, true, nil
}

// EndFleetBlock removes a fleet block (controller role only, else ErrWrongRole; hosts.ErrNotFound when there is
// none): the controller releases its copy at once, the instances at the next sync. after (nil = none) runs once the
// block is removed and its result is added to the audit entry scanner.fleet_block_ended {target, rule}. It returns
// the removed block.
func (s *Service) EndFleetBlock(ctx context.Context, actor authz.Principal, id string, after func(fleetstore.FleetBlock) map[string]any) (fleetstore.FleetBlock, error) {
	b, err := func() (fleetstore.FleetBlock, error) {
		s.blockMu.Lock()
		defer s.blockMu.Unlock()
		b, ok, err := s.FleetBlock(ctx, id)
		if err != nil {
			return b, err
		}
		if !ok {
			if _, err := s.needController(ctx); err != nil {
				return b, err
			}
			return b, hosts.ErrNotFound
		}
		if _, err := s.o.Repo.DeleteFleetBlock(ctx, id); err != nil {
			return b, err
		}
		s.SharesChanged()
		// the controller's own row is released whatever its reason (a local block may have taken it over); a failure
		// is returned, so the API never answers "released" while the controller still blocks
		if s.o.Scanner != nil {
			if _, err := s.o.Scanner.ApplyFleetBlocks(context.WithoutCancel(ctx), nil, []string{id}, s.Name(ctx)); err != nil {
				return b, fmt.Errorf("release the controller's block: %w", err)
			}
		}
		return b, nil
	}()
	if err != nil {
		return fleetstore.FleetBlock{}, err
	}
	details := map[string]any{"target": b.Target, "rule": b.Rule}
	if after != nil {
		for k, v := range after(b) {
			details[k] = v
		}
	}
	s.blockAudit(ctx, actor, "scanner.fleet_block_ended", id, details)
	return b, nil
}

// applyHere applies fleet block copies on this controller; an error is logged (the controller's copy then follows at
// the next change, the instances are not affected).
func (s *Service) applyHere(ctx context.Context, upserts []scanner.FleetBlockCopy, deleteIDs []string) {
	if s.o.Scanner == nil {
		return
	}
	if _, err := s.o.Scanner.ApplyFleetBlocks(context.WithoutCancel(ctx), upserts, deleteIDs, s.Name(ctx)); err != nil {
		s.o.Log.Error("fleet: apply a fleet block on the controller", "error", err)
	}
}

func (s *Service) blockAudit(ctx context.Context, actor authz.Principal, action, id string, details map[string]any) {
	if s.o.Audit == nil {
		return
	}
	if err := s.o.Audit.Record(context.WithoutCancel(ctx), actor, auditIP(ctx), action, "scanner_block", id, details); err != nil {
		s.o.Log.Error("fleet: audit", "action", action, "error", err)
	}
}

func actorLabel(p authz.Principal) string {
	if p.Label != "" {
		return p.Label
	}
	return string(p.Kind)
}

// once reports whether at least every has passed since the last true answer for last.
func (s *Service) once(last *int64, every time.Duration) bool {
	s.warnMu.Lock()
	defer s.warnMu.Unlock()
	now := s.o.Now().UnixMilli()
	if *last != 0 && now-*last < every.Milliseconds() {
		return false
	}
	*last = now
	return true
}

// ReportBlock takes an automatic block of this instance (scanner.SetOnAutoBlock; it never blocks): a managed instance
// queues it for its controller, a controller turns it into a fleet block in the background (Run). Other roles drop it.
func (s *Service) ReportBlock(r scanner.BlockReport) {
	if s.o.Member != nil && s.o.Member.Managed() {
		s.o.Member.ReportBlock(r)
		return
	}
	if s.o.Controller == nil || (r.ExpiresInMS <= 0 && !r.Forever) {
		return
	}
	q := queuedReport{r: r, until: reportUntil(s.o.Now(), r)}
	select {
	case s.local <- q:
	default:
		if s.once(&s.lastLocalWarn, time.Hour) {
			s.o.Log.Warn("fleet: the controller's own blocks are reported faster than they are stored; some stay local")
		}
	}
}

// acceptLocal turns an automatic block of the controller itself into a fleet block (source = its own name).
func (s *Service) acceptLocal(ctx context.Context, q queuedReport) {
	if role, err := s.o.Repo.Role(ctx); err != nil || role != RoleController {
		return
	}
	if !q.r.Forever {
		left := q.until.Sub(s.o.Now()).Milliseconds()
		if left <= 0 {
			return
		}
		q.r.ExpiresInMS = left
	}
	s.acceptReports(ctx, LocalLiveID, s.Name(ctx), []scanner.BlockReport{q.r}, s.o.Now())
}

// acceptBlocks is the controller's handler of a blocks notice of an instance (ControllerOptions.Blocks is set to it).
func (s *Service) acceptBlocks(ctx context.Context, instanceID string, reports []scanner.BlockReport, received time.Time) {
	inst, err := s.o.Repo.GetInstance(ctx, instanceID)
	if err != nil {
		if ctx.Err() == nil {
			s.o.Log.Warn("fleet: blocks of an unknown instance dropped", "error", err)
		}
		return
	}
	if !s.takesBlocks(ctx, instanceID) {
		return
	}
	s.acceptReports(ctx, instanceID, inst.Name, reports, received)
}

// takesBlocks reports whether reports of the instance may become fleet blocks: the fleet_blocks share includes it
// and at its last reconcile it took fleet blocks (its fleet token held scanner:write; the marker copy). An instance
// whose state is unknown since the controller started counts as not taking them.
func (s *Service) takesBlocks(ctx context.Context, instanceID string) bool {
	row, ok, err := s.o.Repo.GetShare(ctx, KindFleetBlocks, FleetBlocksObject)
	if err != nil {
		return false
	}
	var sp *fleetstore.Share
	if ok {
		sp = &row
	}
	if !SharedWith(sp, KindFleetBlocks, instanceID) || s.o.Controller == nil {
		return false
	}
	copies, known := s.o.Controller.CopyStates(instanceID)
	return known && slices.ContainsFunc(copies, func(c CopyState) bool {
		return c.Kind == KindFleetBlocks && c.OriginID == FleetBlocksObject
	})
}

// acceptReports makes a fleet block of every valid report (Ruling R3): the source is the instance (sourceID its ID,
// LocalLiveID for the controller; source its name), the end is
// received + the time left (at most 30 days; none for a Forever report of a honeypot). Reports of an unknown rule
// (a rule ID or honeypot:<domain>), a bad target or without time left are dropped; a never-blocked target is skipped
// quietly.
func (s *Service) acceptReports(ctx context.Context, sourceID, source string, reports []scanner.BlockReport, received time.Time) {
	for _, r := range reports {
		if !slices.Contains(scanner.RuleIDs, r.Rule) && !scanner.IsHoneypotRule(r.Rule) {
			continue
		}
		if r.ExpiresInMS <= 0 && !(r.Forever && scanner.IsHoneypotRule(r.Rule)) {
			continue
		}
		if _, _, err := scanner.ParseTarget(r.Target); err != nil {
			continue
		}
		in := FleetBlockInput{Target: r.Target, Rule: r.Rule, Source: source, SourceID: sourceID, Patterns: r.Patterns}
		if !r.Forever {
			in.Until = received.Add(time.Duration(min(r.ExpiresInMS, maxReportMS)) * time.Millisecond)
			if !in.Until.After(s.o.Now()) {
				continue // ended while the controller held it (takeBlocks)
			}
		}
		_, _, err := s.CreateFleetBlock(ctx, fleetRulesActor, in)
		switch {
		case err == nil, errors.Is(err, scanner.ErrNotBlockable):
		case errors.Is(err, ErrFleetBlocksFull), errors.Is(err, ErrWrongRole):
			return
		default:
			if ctx.Err() == nil {
				s.o.Log.Error("fleet: store a reported block", "source", source, "error", err)
			}
			return
		}
	}
}

type queuedReport struct {
	r     scanner.BlockReport
	until time.Time // zero for a Forever report
}

// reportUntil is the end of a queued report: now + the time left, zero for a Forever report.
func reportUntil(now time.Time, r scanner.BlockReport) time.Time {
	if r.Forever {
		return time.Time{}
	}
	return now.Add(time.Duration(r.ExpiresInMS) * time.Millisecond)
}

// ---- share source (controller) ----

// fleetBlocks returns the active fleet blocks when the fleet_blocks share includes the instance (non-nil, also when
// empty); nil when it does not or the source has no repo.
func (s *shareSource) fleetBlocks(ctx context.Context, instanceID string, rows map[string]*fleetstore.Share) ([]SharedBlock, error) {
	repo := s.notify.shares
	if repo == nil || !SharedWith(rows[FleetBlocksObject], KindFleetBlocks, instanceID) {
		return nil, nil
	}
	list, err := repo.FleetBlocks(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	out := []SharedBlock{}
	for _, b := range list {
		if b.ExpiresAt > 0 && b.ExpiresAt <= now {
			continue
		}
		out = append(out, sharedBlock(b))
	}
	return out, nil
}

// runBlocks runs the controller's fleet block work until ctx ends: the expiry every BlockExpiryEvery (ended blocks
// are deleted; the copies follow at the reconcile) and the controller's own automatic blocks.
func (s *Service) runBlocks(ctx context.Context) {
	t := time.NewTicker(s.o.BlockExpiryEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case q := <-s.local:
			s.acceptLocal(ctx, q)
		case <-t.C:
			s.expireBlocks(ctx)
			s.withdrawNeverBlocked(ctx)
		case <-s.recheck:
			s.withdrawNeverBlocked(ctx)
		}
	}
}

// RecheckFleetBlocks asks the controller to withdraw the fleet blocks its never-block set now covers (the scanner's
// SetOnRecheck: allow list, automatic fleet addresses, a hostname that resolves anew). It never waits.
func (s *Service) RecheckFleetBlocks() {
	select {
	case s.recheck <- struct{}{}:
	default:
	}
}

// withdrawNeverBlocked ends every fleet block whose target the controller's never-block set covers now (controller
// role only): the row goes, the instances release their copies at the next sync (also those without the fleet allow
// list), audited as scanner.fleet_block_ended with reason never_blocked.
func (s *Service) withdrawNeverBlocked(ctx context.Context) {
	if s.o.Scanner == nil {
		return
	}
	if role, err := s.o.Repo.Role(ctx); err != nil || role != RoleController {
		return
	}
	var gone []fleetstore.FleetBlock
	err := func() error {
		s.blockMu.Lock()
		defer s.blockMu.Unlock()
		list, err := s.o.Repo.FleetBlocks(ctx)
		if err != nil {
			return err
		}
		for _, b := range list {
			if s.blockable(b.Target) {
				continue
			}
			if _, err := s.o.Repo.DeleteFleetBlock(ctx, b.ID); err != nil {
				return err
			}
			gone = append(gone, b)
		}
		return nil
	}()
	if err != nil && ctx.Err() == nil {
		s.o.Log.Error("fleet: withdraw never-blocked fleet blocks", "error", err)
	}
	if len(gone) == 0 {
		return
	}
	ids := make([]string, len(gone))
	for i, b := range gone {
		ids[i] = b.ID
	}
	s.applyHere(ctx, nil, ids)
	s.SharesChanged()
	for _, b := range gone {
		s.blockAudit(ctx, fleetCheckActor, "scanner.fleet_block_ended", b.ID, map[string]any{
			"target": b.Target, "rule": b.Rule, "reason": "never_blocked",
		})
	}
}

// expireBlocks deletes the ended fleet blocks (controller role only) and reconciles the instances when there were
// any; the controller's own copies end by their expiry like every block.
func (s *Service) expireBlocks(ctx context.Context) {
	if role, err := s.o.Repo.Role(ctx); err != nil || role != RoleController {
		return
	}
	s.blockMu.Lock()
	ids, err := s.o.Repo.ExpireFleetBlocks(ctx, s.o.Now().UnixMilli())
	s.blockMu.Unlock()
	if err != nil {
		if ctx.Err() == nil {
			s.o.Log.Error("fleet: expire fleet blocks", "error", err)
		}
		return
	}
	if len(ids) > 0 {
		s.applyHere(ctx, nil, ids)
		s.SharesChanged()
	}
}

// FleetScanner is the controller's scanner as the fleet blocks use it (*scanner.Service).
type FleetScanner interface {
	FleetBlockTarget
	Blockable(netip.Addr) bool
	BlockableNet(netip.Prefix) bool
	FleetBlockSkipped()
}

// blockSink is the controller's handler of blocks notices (set by NewService).
type blockSink func(ctx context.Context, instanceID string, reports []scanner.BlockReport, received time.Time)

// heldBlocks is a blocks notice the controller received before it knew the instance's copies.
type heldBlocks struct {
	reports  []scanner.BlockReport
	received time.Time
}

// takeBlocks hands a blocks notice of an instance to the sink (the notice reader of the instance; one at a time).
// Whether the reports become fleet blocks depends on the instance's copies (takesBlocks: the fleet blocks marker), which
// the controller learns at its first reconcile with the instance after the start. A member sends its queued reports at
// once when the connection is up, so a notice that comes before that reconcile is held (at most maxBlockReports
// reports per instance, the oldest are dropped) and handed to the sink when the reconcile has the copies
// (releaseHeldBlocks); dropping it would lose every block made while the controller was down.
func (c *Controller) takeBlocks(ctx context.Context, id string, reports []scanner.BlockReport) {
	fn := c.blocks.Load()
	if fn == nil || len(reports) == 0 {
		return
	}
	if len(reports) > maxReportsPerLine {
		reports = reports[:maxReportsPerLine]
	}
	received := c.o.Now()
	c.mu.Lock()
	if w := c.workers[id]; w != nil && !w.copiesKnown && c.o.Shares != nil {
		w.heldBlocks = append(w.heldBlocks, heldBlocks{reports: reports, received: received})
		n := 0
		for _, h := range w.heldBlocks {
			n += len(h.reports)
		}
		for n > maxBlockReports {
			n -= len(w.heldBlocks[0].reports)
			w.heldBlocks = w.heldBlocks[1:]
		}
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	(*fn)(ctx, id, reports, received)
}

// releaseHeldBlocks hands the blocks notices held for the instance to the sink, with the time they were received (so
// the blocks end when they would have ended). Reconcile calls it after it learned the copies.
func (c *Controller) releaseHeldBlocks(ctx context.Context, held []heldBlocks, id string) {
	fn := c.blocks.Load()
	if fn == nil {
		return
	}
	for _, h := range held {
		(*fn)(ctx, id, h.reports, h.received)
	}
}

// blocksAllowed reports whether the instance takes fleet blocks (its fleet token holds scanner:write; an older npme
// without the field takes none).
func blocksAllowed(st sharesState) bool { return st.BlocksAllowed != nil && *st.BlocksAllowed }

// ---- managed instance ----

// FleetBlockTarget applies the fleet block copies on an instance (*scanner.Service).
type FleetBlockTarget interface {
	ApplyFleetBlocks(ctx context.Context, upserts []scanner.FleetBlockCopy, deleteIDs []string, controller string) (int, error)
	FleetCopies() map[string]int64
	// FleetFullSkips counts the copies skipped because the instance blocks 50000 addresses.
	FleetFullSkips() int64
}

// Fleet blocks decide what this instance blocks, so it takes them only while the fleet token holds scanner:write on all
// resources; else it holds no copy.
const (
	notAppliedSuffix  = "their addresses are never blocked on this instance."
	blocksRightSkip   = "Fleet blocks: The controller's rights on this instance do not include scanner:write."
	blocksUnknownSkip = "Fleet blocks: The controller's rights on this instance could not be read; trying again at the next sync."
)

// setCanBlock sets the rights check of the fleet blocks (NewMember: the fleet token).
func (a *ShareApplier) setCanBlock(fn func(ctx context.Context) (bool, error)) {
	a.blockMu.Lock()
	if a.canBlock == nil {
		a.canBlock = fn
	}
	a.blockMu.Unlock()
}

// blockRight returns whether fleet blocks may apply; a read error keeps the last decision (unknown when there is none).
func (a *ShareApplier) blockRight(ctx context.Context) (allowed, known bool) {
	a.blockMu.Lock()
	fn := a.canBlock
	a.blockMu.Unlock()
	if fn == nil {
		return false, true
	}
	ok, err := fn(ctx)
	a.blockMu.Lock()
	defer a.blockMu.Unlock()
	if err != nil {
		a.o.Log.Warn("fleet: read the rights of the controller for the fleet blocks; keeping the last decision", "error", err)
		return a.blockOK, a.blockKnown
	}
	a.blockOK, a.blockKnown = ok, true
	return ok, true
}

// blockStates returns the fleet block copies this instance holds (kind fleet_block, hash = end in unix ms).
func (a *ShareApplier) blockStates() []CopyState {
	if a.o.Blocks == nil {
		return nil
	}
	m := a.o.Blocks.FleetCopies()
	out := make([]CopyState, 0, len(m))
	for id, exp := range m {
		out = append(out, CopyState{Kind: KindFleetBlock, OriginID: id, Hash: strconv.FormatInt(exp, 10)})
	}
	return out
}

// releaseBlocks releases every fleet block copy (the right is gone). Callers hold a.mu.
func (a *ShareApplier) releaseBlocks(ctx context.Context) error {
	m := a.o.Blocks.FleetCopies()
	if len(m) == 0 {
		return nil
	}
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	_, err := a.o.Blocks.ApplyFleetBlocks(ctx, nil, ids, "")
	if err == nil {
		a.o.Log.Info("fleet: released the fleet blocks; the controller's rights on this instance do not include scanner:write", "count", len(ids))
	}
	return err
}

// blocksAnswer is the blocks part of GET /fleet/shares: whether the instance takes fleet blocks (nil without a block
// target) and the skip text when it does not. Without the right every held copy is released.
func (a *ShareApplier) blocksAnswer(ctx context.Context) (*bool, string) {
	if a.o.Blocks == nil {
		return nil, ""
	}
	ok, known := a.blockRight(ctx)
	switch {
	case !known:
		f := false
		return &f, blocksUnknownSkip
	case !ok:
		a.mu.Lock()
		err := a.releaseBlocks(ctx)
		a.mu.Unlock()
		if err != nil {
			a.o.Log.Error("fleet: release the fleet blocks after a rights change", "error", err)
		}
		f := false
		return &f, blocksRightSkip
	}
	t := true
	return &t, ""
}

// recheckBlocks releases the copies when the fleet token no longer holds scanner:write (new rights). Callers hold the
// member's opMu.
func (a *ShareApplier) recheckBlocks(ctx context.Context) {
	if a.o.Blocks == nil {
		return
	}
	if ok, known := a.blockRight(ctx); ok || !known {
		return
	}
	a.mu.Lock()
	err := a.releaseBlocks(ctx)
	a.mu.Unlock()
	if err != nil {
		a.o.Log.Error("fleet: release the fleet blocks after a rights change", "error", err)
	}
}

// applyBlocks applies the changed fleet blocks and the deleted copies (Apply, a.mu held) and returns the skip texts.
func (a *ShareApplier) applyBlocks(ctx context.Context, blocks []SharedBlock, deleteIDs []string) ([]string, error) {
	ok, known := a.blockRight(ctx)
	switch {
	case !known:
		// deletes only release: they are safe without knowing the rights
		if len(deleteIDs) > 0 {
			if _, err := a.o.Blocks.ApplyFleetBlocks(ctx, nil, deleteIDs, ""); err != nil {
				return nil, err
			}
		}
		return []string{blocksUnknownSkip}, nil
	case !ok:
		return []string{blocksRightSkip}, a.releaseBlocks(ctx)
	}
	a.stateMu.Lock()
	nameFn := a.ctrlName
	a.stateMu.Unlock()
	name := ""
	if nameFn != nil {
		name = nameFn()
	}
	bad := 0
	copies := make([]scanner.FleetBlockCopy, 0, len(blocks))
	for _, b := range blocks {
		if b.ID == "" || len(b.ID) > 64 || !blockRuleRe.MatchString(b.Rule) || len(b.Patterns) > maxBlockPatterns {
			bad++
			continue
		}
		c := copyOf(b, name)
		c.Note = cleanText(c.Note)
		if c.Origin != nil {
			c.Origin.InstanceName = cleanText(c.Origin.InstanceName)
			if len(c.Origin.InstanceID) > 64 {
				c.Origin.InstanceID = ""
			}
		}
		for i := range c.Patterns {
			c.Patterns[i] = cleanText(c.Patterns[i])
		}
		copies = append(copies, c)
	}
	full := a.o.Blocks.FleetFullSkips()
	n, err := a.o.Blocks.ApplyFleetBlocks(ctx, copies, deleteIDs, name)
	if err != nil {
		return nil, err
	}
	var out []string
	if n += bad; n > 0 {
		out = append(out, fmt.Sprintf("%d fleet blocks are not applied: %s", n, notAppliedSuffix))
	}
	if f := a.o.Blocks.FleetFullSkips() - full; f > 0 {
		out = append(out, fmt.Sprintf("Fleet blocks: %d are not applied: this instance already blocks 50000 addresses.", f))
	}
	return out, nil
}

// ---- member: reports to the controller ----

// Managed reports whether this instance has a controller (memory only; no load).
func (m *Member) Managed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mem != nil
}

// ReportBlock queues an automatic block for the controller (at most 1000; the oldest are dropped). It never blocks;
// sendHealth sends the queue on the notice channel while a controller connection is up.
func (m *Member) ReportBlock(r scanner.BlockReport) {
	if r.ExpiresInMS <= 0 && !r.Forever {
		return
	}
	q := queuedReport{r: r, until: reportUntil(m.o.Now(), r)}
	m.repMu.Lock()
	m.reports = append(m.reports, q)
	if over := len(m.reports) - maxBlockReports; over > 0 {
		m.reports = slices.Delete(m.reports, 0, over)
	}
	m.repMu.Unlock()
	select {
	case m.reportC <- struct{}{}:
	default:
	}
}

// takeReports empties the queue and returns its reports with the time left now; reports without time left are dropped.
func (m *Member) takeReports() []scanner.BlockReport {
	m.repMu.Lock()
	q := m.reports
	m.reports = nil
	m.repMu.Unlock()
	now := m.o.Now()
	out := make([]scanner.BlockReport, 0, len(q))
	for _, x := range q {
		r := x.r
		if !r.Forever {
			left := x.until.Sub(now).Milliseconds()
			if left <= 0 {
				continue
			}
			r.ExpiresInMS = left
		}
		out = append(out, r)
	}
	return out
}

// requeueReports puts reports that were not sent back in front of the queue (bounded like ReportBlock).
func (m *Member) requeueReports(rs []scanner.BlockReport) {
	if len(rs) == 0 {
		return
	}
	now := m.o.Now()
	back := make([]queuedReport, 0, len(rs))
	for _, r := range rs {
		back = append(back, queuedReport{r: r, until: reportUntil(now, r)})
	}
	m.repMu.Lock()
	m.reports = append(back, m.reports...)
	if over := len(m.reports) - maxBlockReports; over > 0 {
		m.reports = slices.Delete(m.reports, 0, over)
	}
	m.repMu.Unlock()
	select {
	case m.reportC <- struct{}{}:
	default:
	}
}

// splitReports cuts rs into notice lines of at most maxReportsPerLine reports that stay within maxNoticeLine.
func splitReports(rs []scanner.BlockReport) [][]scanner.BlockReport {
	if len(rs) == 0 {
		return nil
	}
	if len(rs) > maxReportsPerLine {
		return append(splitReports(rs[:maxReportsPerLine]), splitReports(rs[maxReportsPerLine:])...)
	}
	b, err := json.Marshal(Notice{Type: NoticeBlocks, Blocks: rs})
	if err == nil && len(b) < maxNoticeLine {
		return [][]scanner.BlockReport{rs}
	}
	if len(rs) == 1 {
		return nil // one report never gets this large (its texts are cut); dropped
	}
	h := len(rs) / 2
	return append(splitReports(rs[:h]), splitReports(rs[h:])...)
}
