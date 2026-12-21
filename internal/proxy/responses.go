package proxy

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
)

// responsesKey is the config kv key of the instance setting of the answers to blocked addresses and limited requests.
const responsesKey = "blocking.responses"

// The answers to blocked addresses and limited requests (hosts.Response): every render uses the host's own response,
// else the instance's: its own setting (kv blocking.responses), or with mode fleet the fleet default a controller
// shares with this instance (part of the shared blocking rules, sites by name). A site the instance does not have gives
// the fallback (status 403 or 429 with the built-in page; nginx.ResolveResponse).

// LoadResponses reads the instance setting at start, before the first Apply. A missing key gives the defaults; a
// stored value that cannot be read gives the defaults with an error log (the answers are never worse than close).
func (s *Service) LoadResponses(ctx context.Context) error {
	set, err := s.readResponses(ctx)
	s.mu.Lock()
	s.resp = set
	s.mu.Unlock()
	return err
}

func (s *Service) readResponses(ctx context.Context) (hosts.ResponseSettings, error) {
	v, ok, err := s.s.KVGet(ctx, responsesKey)
	if err != nil {
		return hosts.DefaultResponseSettings(), fmt.Errorf("read the block responses: %w", err)
	}
	if !ok {
		return hosts.DefaultResponseSettings(), nil
	}
	var set hosts.ResponseSettings
	if json.Unmarshal([]byte(v), &set) != nil || set.Normalize() != nil {
		s.log.Error("the stored block responses cannot be read; the defaults apply until they are saved again")
		return hosts.DefaultResponseSettings(), nil
	}
	return set, nil
}

// SetFleetResponses sets the fleet default a controller shares with this instance (nil = none) and the controller's
// name. It only stores them: the next render uses them (ApplyResponses renders at once when the answers changed).
func (s *Service) SetFleetResponses(r *hosts.Responses, controller string) {
	var cp *hosts.Responses
	if r != nil {
		c := *r
		if err := c.Normalize(true); err != nil {
			s.log.Error("the fleet's block responses are invalid; this instance uses its own", "error", err)
		} else {
			cp = &c
		}
	}
	s.respMu.Lock()
	s.respFleet, s.respController = cp, controller
	if cp == nil {
		s.respController = ""
	}
	s.respMu.Unlock()
	select {
	case s.respSignal <- struct{}{}:
	default: // a render is already pending: it reads the latest default
	}
}

// RunResponses renders the config after every change of the fleet default (ApplyResponses) until ctx ends. A config
// nginx rejects keeps the old one and is logged.
func (s *Service) RunResponses(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.respSignal:
		}
		if err := s.ApplyResponses(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("block responses: nginx did not take the fleet's responses; the old config stays", "error", err)
		}
	}
}

// responsesLocked returns the answers in use (the fleet default with mode fleet while one is held, else the own
// setting) and the own setting. Callers hold s.mu.
func (s *Service) responsesLocked() (inUse, own hosts.Responses, fromFleet bool) {
	own = s.resp.Responses
	s.respMu.Lock()
	f := s.respFleet
	s.respMu.Unlock()
	if f != nil && s.resp.Mode != hosts.ResponseModeOwn {
		return *f, own, true
	}
	return own, own, false
}

// resolvedResponses are the answers in use with their sites resolved against names (a fleet default names its site).
func resolvedResponses(r hosts.Responses, names map[string]string) hosts.Responses {
	b, _ := nginx.ResolveResponse(r.Blocked, false, names)
	l, _ := nginx.ResolveResponse(r.Limited, true, names)
	return hosts.Responses{Blocked: b, Limited: l}
}

// ApplyResponses renders the stored state when the answers in use differ from the last render (a new fleet default,
// a site of the fleet default's name created, renamed or deleted): nginx -t, then a reload. A config nginx rejects
// keeps the old one (nginx.reload_failed, like Apply).
func (s *Service) ApplyResponses(ctx context.Context) error {
	s.mu.Lock()
	inUse, _, _ := s.responsesLocked()
	names, err := s.repo.SiteNames(ctx, s.s.DB)
	same := err == nil && resolvedResponses(inUse, names) == s.respRendered
	s.mu.Unlock()
	if err != nil || same {
		return err
	}
	return s.Apply(ctx)
}

// SitesChanged tells the service that a site was created, renamed or deleted: the fleet default names its sites, so
// RunResponses renders again when the answers in use resolve differently now.
func (s *Service) SitesChanged() {
	select {
	case s.respSignal <- struct{}{}:
	default:
	}
}

// ResponseSettingsView is the instance setting with what this instance answers.
type ResponseSettingsView struct {
	Settings hosts.ResponseSettings
	// Fleet is the fleet default a controller shares with this instance (sites by name); nil when it holds none.
	Fleet      *hosts.Responses
	Controller string
	// InUse are the answers nginx renders (own or fleet, sites resolved to this instance's sites by ID), Source own or
	// fleet; BlockedFallback and LimitedFallback are set when the chosen site does not exist here (InUse holds the
	// fallback: status 403 or 429 with the built-in page).
	InUse                            hosts.Responses
	Source                           string
	BlockedFallback, LimitedFallback bool
	// SiteNames maps the IDs of this instance's sites to their names.
	SiteNames map[string]string
}

// ResponseSettings returns the instance setting with the answers in use.
func (s *Service) ResponseSettings(ctx context.Context) (ResponseSettingsView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.repo.SiteNames(ctx, s.s.DB)
	if err != nil {
		return ResponseSettingsView{}, err
	}
	return s.responseViewLocked(names), nil
}

func (s *Service) responseViewLocked(names map[string]string) ResponseSettingsView {
	inUse, _, fromFleet := s.responsesLocked()
	v := ResponseSettingsView{Settings: s.resp, Source: hosts.ResponseModeOwn, SiteNames: names}
	s.respMu.Lock()
	if s.respFleet != nil {
		f := *s.respFleet
		v.Fleet, v.Controller = &f, s.respController
	}
	s.respMu.Unlock()
	if fromFleet {
		v.Source = hosts.ResponseModeFleet
	}
	var ok bool
	v.InUse.Blocked, ok = nginx.ResolveResponse(inUse.Blocked, false, names)
	v.BlockedFallback = !ok
	v.InUse.Limited, ok = nginx.ResolveResponse(inUse.Limited, true, names)
	v.LimitedFallback = !ok
	return v
}

// UpdateResponseSettings validates and stores the instance setting (sites must exist here), renders and tests the
// config with it and activates it (audit settings.responses_updated); with dryRun it only renders and tests. A share
// change hook tells the fleet (a controller shares its setting as the fleet default).
func (s *Service) UpdateResponseSettings(ctx context.Context, a Actor, in hosts.ResponseSettings, dryRun bool) (ResponseSettingsView, error) {
	// a site given only by name (a YAML import) is this instance's site of that name
	for _, f := range []struct {
		field string
		r     *hosts.Response
	}{{"blocked.site_name", &in.Blocked}, {"limited.site_name", &in.Limited}} {
		if f.r.Kind != hosts.ResponseSite || f.r.SiteID != "" || f.r.SiteName == "" {
			continue
		}
		names, err := s.repo.SiteNames(ctx, s.s.DB)
		if err != nil {
			return ResponseSettingsView{}, err
		}
		for id, name := range names {
			if name == f.r.SiteName {
				f.r.SiteID = id
			}
		}
		if f.r.SiteID == "" {
			return ResponseSettingsView{}, &hosts.ValidationError{Field: f.field, Reason: "site not found"}
		}
	}
	if err := in.Normalize(); err != nil {
		return ResponseSettingsView{}, err
	}
	b, err := json.Marshal(in)
	if err != nil {
		return ResponseSettingsView{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return ResponseSettingsView{}, err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	for _, f := range []struct {
		field string
		r     hosts.Response
	}{{"blocked.site_id", in.Blocked}, {"limited.site_id", in.Limited}} {
		if f.r.Kind != hosts.ResponseSite {
			continue
		}
		ok, err := s.repo.SiteExists(ctx, tx, f.r.SiteID)
		if err != nil {
			return ResponseSettingsView{}, err
		}
		if !ok {
			return ResponseSettingsView{}, &hosts.ValidationError{Field: f.field, Reason: "site not found"}
		}
	}
	old := s.resp
	s.resp = in
	restore := func() { s.resp = old }
	st, err := s.loadState(ctx, tx)
	if err != nil {
		restore()
		return ResponseSettingsView{}, err
	}
	p, err := s.ap.Prepare(ctx, st)
	if err != nil {
		restore()
		return ResponseSettingsView{}, err
	}
	if dryRun {
		p.Discard()
		v := s.responseViewLocked(st.Sites)
		restore()
		return v, nil
	}
	if err := s.s.KVSetTx(ctx, tx, responsesKey, string(b)); err != nil {
		p.Discard()
		restore()
		return ResponseSettingsView{}, err
	}
	if err := tx.Commit(); err != nil {
		p.Discard()
		restore()
		return ResponseSettingsView{}, err
	}
	var activateErr error
	if err := p.Activate(); err != nil {
		p.Discard()
		s.log.Error("activating nginx config failed after the block responses were saved", "error", err)
		activateErr = fmt.Errorf("%w: %w", ErrActivateFailed, err)
		s.reloadFailed("responses", "reload", nil)
	} else {
		s.ev.Resolve(events.NginxReloadFailed, "nginx")
	}
	s.applied(st)
	if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, "settings.responses_updated", "settings", "responses",
		map[string]any{"before": old, "after": in}); err != nil {
		s.log.Error("writing audit entry failed", "action", "settings.responses_updated", "error", err)
	}
	s.shareChanged(false, activateErr)
	return s.responseViewLocked(st.Sites), activateErr
}

// SharedResponses returns the own setting as the fleet default a controller shares: sites by name (site IDs differ
// between instances). A site that no longer exists is left out (the instances use the fallback).
func (s *Service) SharedResponses(ctx context.Context) (*hosts.Responses, error) {
	s.mu.Lock()
	own := s.resp.Responses
	s.mu.Unlock()
	names, err := s.repo.SiteNames(ctx, s.s.DB)
	if err != nil {
		return nil, err
	}
	d := hosts.DefaultResponses()
	for _, p := range []struct{ r, def *hosts.Response }{{&own.Blocked, &d.Blocked}, {&own.Limited, &d.Limited}} {
		if p.r.Kind != hosts.ResponseSite {
			continue
		}
		if p.r.SiteName, p.r.SiteID = names[p.r.SiteID], ""; p.r.SiteName == "" {
			*p.r = *p.def
		}
	}
	return &own, nil
}
