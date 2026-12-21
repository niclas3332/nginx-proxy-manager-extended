package fleet

import (
	"context"
	"encoding/json"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// Fleet-wide host sweep (F6): every instance reports the addresses that requested several of its hosts (notice
// host_sweep, scanner.TakeSweep); the controller counts the hosts of all instances together, its own included
// (scanner.ObserveFleetSweep), and an address whose union reaches the threshold becomes a fleet block (rule
// host_sweep). Without a controller connection an instance blocks on its own count (scanner.Observe).
const (
	// maxSweepReports bounds the addresses taken per tick (member and the controller's own) and per notice line.
	maxSweepReports = 500
	// sweepQueueSize bounds the notice batches waiting for the union tracker (full = dropped).
	sweepQueueSize = 64
	// defaultSweepEvery is the period of the sweep reports.
	defaultSweepEvery = 5 * time.Second
)

// SweepSource gives the host sweep reports of this instance (*scanner.Service).
type SweepSource interface {
	TakeSweep(max int) []scanner.SweepReport
}

// SweepSink counts host sweep reports of the fleet together (*scanner.Service of the controller).
type SweepSink interface {
	ObserveFleetSweep(reports []scanner.SweepReport, received time.Time)
}

// splitSweep cuts rs into notice lines that stay below maxNoticeLine (a report larger than a line alone is dropped; with
// at most 64 hosts of at most 253 characters it never is).
func splitSweep(rs []scanner.SweepReport) [][]scanner.SweepReport {
	if len(rs) == 0 {
		return nil
	}
	empty, err := json.Marshal(Notice{Type: NoticeSweep, Sweep: []scanner.SweepReport{{}}})
	if err != nil {
		return nil
	}
	one, _ := json.Marshal(scanner.SweepReport{})
	base := len(empty) - len(one) // the line without its reports: {"type":"host_sweep","sweep":[]}
	var (
		out  [][]scanner.SweepReport
		part []scanner.SweepReport
		size = base
	)
	for _, r := range rs {
		b, err := json.Marshal(r)
		if err != nil || base+len(b) >= maxNoticeLine {
			continue
		}
		add := len(b)
		if len(part) > 0 {
			add++ // the comma
		}
		if size+add >= maxNoticeLine {
			out = append(out, part)
			part, size, add = nil, base, len(b)
		}
		part = append(part, r)
		size += add
	}
	if len(part) > 0 {
		out = append(out, part)
	}
	return out
}

// sendSweep takes up to maxSweepReports host sweep reports and writes them as notice lines (member, every SweepEvery
// while a controller connection is up). Reports of a failed write are lost: an address is reported again once one of
// its hosts moves 60 s past its last report.
func (m *Member) sendSweep(write func(Notice) error) error {
	for _, part := range splitSweep(m.o.Sweep.TakeSweep(maxSweepReports)) {
		if err := write(Notice{Type: NoticeSweep, Sweep: part}); err != nil {
			return err
		}
	}
	return nil
}

// sweepBatch is one host_sweep notice line of an instance with the time it arrived.
type sweepBatch struct {
	reports  []scanner.SweepReport
	received time.Time
}

// takeSweep queues a host_sweep notice line of an instance for the union tracker without waiting; a full queue drops
// it (logged at most once a minute).
func (c *Controller) takeSweep(reports []scanner.SweepReport) {
	if c.o.Sweep == nil || len(reports) == 0 {
		return
	}
	if len(reports) > maxSweepReports {
		reports = reports[:maxSweepReports]
	}
	select {
	case c.sweepQ <- sweepBatch{reports: reports, received: c.o.Now()}:
	default:
		now := c.o.Now().UnixMilli()
		prev := c.sweepDropAt.Load()
		if (prev == 0 || now-prev >= time.Minute.Milliseconds()) && c.sweepDropAt.CompareAndSwap(prev, now) {
			c.o.Log.Warn("fleet: host sweep reports of the instances are dropped; the controller counts them slower than they arrive")
		}
	}
}

// runSweep hands the queued host_sweep lines to the union tracker and, every SweepEvery while this instance is a
// controller, its own reports (SweepSelf). It returns when ctx ends.
func (c *Controller) runSweep(ctx context.Context) {
	if c.o.Sweep == nil {
		return
	}
	var tick <-chan time.Time
	if c.o.SweepSelf != nil {
		t := time.NewTicker(c.o.SweepEvery)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-c.sweepQ:
			c.o.Sweep.ObserveFleetSweep(b.reports, b.received)
		case <-tick:
			if role, err := c.o.Repo.Role(ctx); err != nil || role != RoleController {
				continue
			}
			if rs := c.o.SweepSelf.TakeSweep(maxSweepReports); len(rs) > 0 {
				c.o.Sweep.ObserveFleetSweep(rs, c.o.Now())
			}
		}
	}
}

// SweepBlocker returns the fleet blocker of the union host sweep (scanner.SetFleetBlocker): it makes a fleet block
// whose source is this controller's name. On another role it fails with ErrWrongRole, so the scanner blocks here.
func (s *Service) SweepBlocker() scanner.FleetBlocker { return sweepBlocker{s} }

type sweepBlocker struct{ s *Service }

func (b sweepBlocker) CreateFleetBlock(ctx context.Context, actor authz.Principal, in scanner.FleetBlockRequest) error {
	_, _, err := b.s.CreateFleetBlock(ctx, actor, FleetBlockInput{Target: in.Target, Rule: in.Rule, Source: b.s.Name(ctx),
		SourceID: LocalLiveID, Patterns: in.Patterns, Until: in.Until})
	return err
}
