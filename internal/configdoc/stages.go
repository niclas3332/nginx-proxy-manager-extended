package configdoc

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

// section is one YAML v2 section that runs through REST. export adds the section to the document; plan adds its
// items and queued operations to the planner. Both see the whole document.
type section struct {
	key    string
	stage  int
	export func(context.Context, *Exporter, *Doc) error
	plan   func(context.Context, *Planner, Doc) error
}

// Import stages. Stage 2 is the proxy engine (YAML v1 sections and hosts: one transaction, one nginx test, one
// reload); the other stages run the sections below.
const (
	StageHosting  = 1 // sites and apps
	StageProxy    = 2 // networks, proxy profiles, access lists, DNS credentials, certificates, hosts
	StageGit      = 3 // git sources
	StageUptime   = 4 // uptime monitors and status pages
	StageNotify   = 5 // notification channels and rules
	StageSettings = 6 // saved analytics filters, settings
)

var stageNames = map[int]string{
	StageHosting: "sites and apps", StageProxy: "hosts and certificates", StageGit: "git sources",
	StageUptime: "uptime monitors and status pages", StageNotify: "notifications", StageSettings: "settings",
}

// sections in stage order.
var sections = []section{
	{key: "sites", stage: StageHosting, export: exportSites, plan: planSites},
	{key: "apps", stage: StageHosting, export: exportApps, plan: planApps},
	{key: "git_sources", stage: StageGit, export: exportGit, plan: planGit},
	{key: "uptime", stage: StageUptime, export: exportUptime, plan: planUptime},
	{key: "notifications", stage: StageNotify, export: exportNotify, plan: planNotify},
	{key: "segments", stage: StageSettings, export: exportSegments, plan: planSegments},
	{key: "settings", stage: StageSettings, export: exportSettings, plan: planSettings},
}

// ExportSections adds the YAML v2 sections to d. skip maps a section key to the reason it is left out (a line in
// d.Skipped, for example a missing read scope). e.Names is loaded when nil.
func ExportSections(ctx context.Context, e *Exporter, d *Doc, skip map[string]string) error {
	if e.Names == nil {
		e.Names = NewNames()
		if err := e.Names.reload(ctx, e.REST); err != nil {
			return err
		}
	}
	for _, s := range sections {
		if why, ok := skip[s.key]; ok {
			if e.HostID == "" {
				d.Skipped = append(d.Skipped, fmt.Sprintf("section %s: %s", s.key, why))
			}
			continue
		}
		if err := s.export(ctx, e, d); err != nil {
			return err
		}
	}
	return nil
}

// ErrPartial is matched (errors.Is) by the *PartialError of an import that failed at a later stage.
var ErrPartial = errors.New("config import: partly applied")

// PartialError is an import that failed after earlier stages were saved. Saved names the stages that wrote
// something (a stage that failed after some of its objects were written ends with " (partly)", hosts and certificates
// that nginx did not load end with " (nginx did not load it)"); Kind and Name are
// the failing item ("" when the error has no item); Err is a *RESTError or the error of the proxy engine.
type PartialError struct {
	Saved      []string
	Kind, Name string
	Err        error
}

func (e *PartialError) Error() string {
	return fmt.Sprintf("config import: saved %s; failed %s %q: %v", strings.Join(e.Saved, ", "), Label(e.Kind), e.Name, e.Err)
}

func (e *PartialError) Unwrap() error { return e.Err }

func (e *PartialError) Is(target error) bool { return target == ErrPartial }

// Detail is the problem detail of a partial import; detail is the text of Err.
func (e *PartialError) Detail(detail string) string {
	saved := "nothing"
	if len(e.Saved) > 0 {
		saved = strings.Join(e.Saved, ", ")
	}
	failed := detail
	if e.Name != "" || e.Kind != "" {
		failed = fmt.Sprintf("%s %q: %s", Label(e.Kind), e.Name, detail)
	}
	return fmt.Sprintf("Saved: %s. Failed: %s.", saved, strings.TrimSuffix(failed, "."))
}

// ImportV2 imports a v1 or v2 document. A pre-flight plans every section (sections that run through REST check each
// queued operation with dry_run=true when all its references exist) and the proxy engine; any blocked item on a run
// that is not a dry run returns ErrBlocked and writes nothing. A dry run returns the plan and the nginx diff of the
// proxy engine. Otherwise the stages run in order, each re-reading the stored state: 1 sites and apps, 2 the proxy
// engine, 3 git sources, 4 uptime, 5 notifications, 6 settings. An error after something was saved is a
// *PartialError (errors.Is ErrPartial); what was saved stays saved, and the same document imports again with those
// objects unchanged. proxy.ErrActivateFailed of stage 2 lets the later stages run and is returned at the end. p and c
// are only used when the document has YAML v1 content. The plan of a run that is not a dry run holds the items of
// each stage as that stage ran, with the messages its operations added (for example the key of a new deploy key).
func ImportV2(ctx context.Context, p *proxy.Service, c *certs.Service, r REST, a proxy.Actor, d Doc, dryRun bool) (Result, error) {
	names := NewNames()
	if err := names.reload(ctx, r); err != nil {
		return Result{}, err
	}
	res := Result{DryRun: dryRun}
	items := map[int][]*Item{} // stage → its items
	var v1 Changes
	for stage := StageHosting; stage <= StageSettings; stage++ {
		if stage == StageProxy {
			if !d.HasV1() {
				continue
			}
			plan, ch, err := planV1(ctx, p, c, names, d)
			if err != nil {
				return Result{}, err
			}
			v1 = ch
			for i := range plan.Items {
				items[stage] = append(items[stage], &plan.Items[i])
				// hosts of the document can be referenced by later sections
				switch it := plan.Items[i]; {
				case it.Kind != KindHost:
				case it.Status == StatusNew:
					names.AddPending(KindHost, it.Name)
				case it.Status == StatusBlocked && it.ExistingID == "":
					names.Block(KindHost, it.Name)
				}
			}
			continue
		}
		for _, s := range sections {
			if s.stage != stage {
				continue
			}
			pl := &Planner{REST: r, Names: names, Stage: stage}
			if err := s.plan(ctx, pl, d); err != nil {
				return Result{}, err
			}
			if err := pl.preflight(ctx); err != nil {
				return Result{}, err
			}
			pl.finish()
			for _, it := range pl.items {
				if it.Status == StatusBlocked && it.ExistingID == "" {
					names.Block(it.Kind, it.Name) // references to it are blocked too
				}
			}
			items[stage] = append(items[stage], pl.items...)
		}
	}
	res.Plan = planOf(items)
	if res.Plan.Blocked && !dryRun {
		return res, ErrBlocked
	}
	if dryRun {
		if !d.HasV1() {
			return res, nil
		}
		var err error
		res.Diff, err = Apply(ctx, p, c, a, v1, true)
		return res, err
	}

	var saved []string
	var activateErr error
	fail := func(stage int, wrote bool, kind, name string, err error) (Result, error) {
		if wrote {
			saved = append(saved, stageNames[stage]+" (partly)")
		}
		if len(saved) == 0 {
			// nothing saved: the problem as it is, its detail naming the item
			var re *RESTError
			if name != "" && errors.As(err, &re) {
				return res, &RESTError{Status: re.Status, Code: re.Code, Detail: fmt.Sprintf("%s %q: %s", Label(kind), name, re.Detail)}
			}
			return res, err
		}
		return res, &PartialError{Saved: saved, Kind: kind, Name: name, Err: err}
	}
	for stage := StageHosting; stage <= StageSettings; stage++ {
		if stage == StageProxy {
			if !d.HasV1() {
				continue
			}
			// the sites and apps of stage 1 are stored now
			if err := names.reload(ctx, r); err != nil {
				return fail(stage, false, "", "", err)
			}
			plan, ch, err := planV1(ctx, p, c, names, d)
			if err != nil {
				return fail(stage, false, "", "", err)
			}
			if plan.Blocked {
				// the stored state changed since the pre-flight
				if len(saved) == 0 {
					res.Plan = plan
					return res, ErrBlocked
				}
				it := firstBlocked(plan.Items)
				return fail(stage, false, it.Kind, it.Name, blockedError(it))
			}
			diff, err := Apply(ctx, p, c, a, ch, false)
			switch {
			case errors.Is(err, proxy.ErrActivateFailed):
				activateErr = err
			case err != nil:
				var item *ItemFailure
				if errors.As(err, &item) {
					return fail(stage, false, item.Kind, item.Name, err)
				}
				return fail(stage, false, "", "", err)
			}
			res.Diff = diff
			items[stage] = nil
			for i := range plan.Items {
				items[stage] = append(items[stage], &plan.Items[i])
			}
			switch {
			case activateErr != nil:
				saved = append(saved, stageNames[stage]+" (nginx did not load it)")
			case !ch.empty():
				saved = append(saved, stageNames[stage])
			}
			continue
		}
		wrote := false
		if err := names.reload(ctx, r); err != nil {
			return fail(stage, wrote, "", "", err)
		}
		var ran []*Item
		for _, s := range sections {
			if s.stage != stage {
				continue
			}
			pl := &Planner{REST: r, Names: names, Stage: stage}
			if err := s.plan(ctx, pl, d); err != nil {
				return fail(stage, wrote, "", "", err)
			}
			for _, it := range pl.items {
				if it.blocked() {
					return fail(stage, wrote, it.Kind, it.Name, blockedError(*it))
				}
			}
			for _, q := range pl.queue {
				out, err := pl.call(ctx, q, false)
				if err == nil {
					wrote = true
					if q.then != nil {
						err = q.then(out)
					}
				}
				if err != nil {
					return fail(stage, wrote, q.it.Kind, q.it.Name, err)
				}
			}
			pl.finish()
			ran = append(ran, pl.items...)
		}
		items[stage] = ran
		if wrote {
			saved = append(saved, stageNames[stage])
		}
	}
	res.Plan = planOf(items)
	return res, activateErr
}

// planV1 plans the YAML v1 part against the stored state; names resolves the sites and apps of site and app hosts.
func planV1(ctx context.Context, p *proxy.Service, c *certs.Service, names *Names, d Doc) (Plan, Changes, error) {
	cur, err := LoadCurrent(ctx, NewSource(p, c))
	if err != nil {
		return Plan{}, Changes{}, err
	}
	cur.CheckHost = func(h hosts.Host) error { _, err := p.CheckHost(ctx, h); return err }
	cur.Names = names
	cur.Managed = func(kind, id string) bool {
		if kind == fleetapply.KindAccessList {
			return p.FleetManaged(ctx, kind, id)
		}
		return c.FleetManaged(ctx, kind, id)
	}
	return BuildPlan(d, cur)
}

// planOf builds the plan of the items, in stage order.
func planOf(byStage map[int][]*Item) Plan {
	plan := Plan{Counts: map[string]int{StatusNew: 0, StatusUpdate: 0, StatusUnchanged: 0, StatusBlocked: 0}}
	for stage := StageHosting; stage <= StageSettings; stage++ {
		for _, it := range byStage[stage] {
			plan.Items = append(plan.Items, *it)
			plan.Counts[it.Status]++
		}
	}
	plan.Blocked = plan.Counts[StatusBlocked] > 0
	return plan
}

func firstBlocked(items []Item) Item {
	for _, it := range items {
		if it.Status == StatusBlocked {
			return it
		}
	}
	return Item{}
}

// blockedError is the first blocking message of it as a *RESTError (422).
func blockedError(it Item) error {
	for _, m := range it.Messages {
		if m.Severity == SeverityBlocking {
			return &RESTError{Status: 422, Code: m.Code, Detail: m.Text}
		}
	}
	return &RESTError{Status: 422, Code: "config_import_blocked", Detail: "The item is blocked."}
}
