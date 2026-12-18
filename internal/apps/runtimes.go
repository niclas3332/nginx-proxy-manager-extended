package apps

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
)

// RuntimeUsers returns a lookup of the names of the apps (sorted) that use a runtime version.
func (s *Service) RuntimeUsers(ctx context.Context) (func(kind runtimes.Kind, version string) []string, error) {
	list, err := s.repo.List(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	return usersOf(list), nil
}

func usersOf(list []App) func(runtimes.Kind, string) []string {
	by := map[string][]string{}
	for _, a := range list { // sorted by name
		k := string(a.Runtime) + " " + a.RuntimeVersion
		by[k] = append(by[k], a.Name)
	}
	return func(kind runtimes.Kind, version string) []string {
		return slices.Clone(by[string(kind)+" "+version])
	}
}

// runningUsers adds to stored the apps whose running instances still use a runtime (an instance started before the
// app's runtime version changed, until its restart). Call with s.mu held.
func (s *Service) runningUsers(list []App, stored func(runtimes.Kind, string) []string) func(runtimes.Kind, string) []string {
	names := make(map[string]string, len(list))
	for _, a := range list {
		names[a.ID] = a.Name
	}
	running := map[string][]string{}
	for _, li := range s.live {
		if li.inst == nil || li.inst.Exited() || li.runtime == "" {
			continue
		}
		id, _, _ := strings.Cut(li.appID, "~") // a preview runs with its app's runtime
		if n, ok := names[id]; ok {
			running[li.runtime] = append(running[li.runtime], n)
		}
	}
	return func(kind runtimes.Kind, version string) []string {
		out := stored(kind, version)
		for _, n := range running[string(kind)+" "+version] {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
		return out
	}
}

// InstallRuntime starts the download of a runtime (runtimes.Manager.Install; audit runtime.installed). dryRun only
// checks that the version can be installed (runtimes.ErrNotFound; a failed Node.js index fetch is a download error).
func (s *Service) InstallRuntime(ctx context.Context, actor Actor, kind runtimes.Kind, version string, dryRun bool) error {
	if err := s.mutable(); err != nil {
		return err
	}
	if s.runtimes == nil {
		return ErrDisabled
	}
	if dryRun {
		avail, err := s.runtimes.Available(ctx, false)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(avail, func(a runtimes.Available) bool { return a.Kind == kind && a.Version == version }) {
			return runtimes.ErrNotFound
		}
		return nil
	}
	if err := s.runtimes.Install(ctx, kind, version); err != nil {
		return err
	}
	s.auditRuntime(ctx, actor, "runtime.installed", kind, version)
	return nil
}

// DeleteRuntime deletes a runtime unless an app uses it (an error wrapping runtimes.ErrInUse with the app names). The
// service mutex is held while the runtime manager checks and deletes, and Create and Update check the runtime under the
// same mutex, so no app starts to use the runtime meanwhile. dryRun only checks.
func (s *Service) DeleteRuntime(ctx context.Context, actor Actor, kind runtimes.Kind, version string, dryRun bool) error {
	if err := s.mutable(); err != nil {
		return err
	}
	if s.runtimes == nil {
		return ErrDisabled
	}
	err := func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		list, err := s.repo.List(ctx, s.st.DB)
		if err != nil {
			return err
		}
		users := s.runningUsers(list, usersOf(list))
		if !dryRun {
			return s.runtimes.Delete(ctx, kind, version, users)
		}
		if names := users(kind, version); len(names) > 0 {
			return fmt.Errorf("%w: %s", runtimes.ErrInUse, strings.Join(names, ", "))
		}
		rows, err := s.runtimes.List(ctx)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(rows, func(r runtimes.Installed) bool { return r.Kind == kind && r.Version == version }) {
			return runtimes.ErrNotFound
		}
		return nil
	}()
	if err != nil || dryRun {
		return err
	}
	s.auditRuntime(ctx, actor, "runtime.deleted", kind, version)
	return nil
}

func (s *Service) auditRuntime(ctx context.Context, a Actor, action string, kind runtimes.Kind, version string) {
	if s.audit == nil {
		return
	}
	target := string(kind) + "/" + version
	if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, action, "runtime", target,
		map[string]any{"kind": string(kind), "version": version}); err != nil {
		s.log.Error("writing audit entry failed", "action", action, "target", target, "error", err)
	}
}

// Container returns the last container memory sample of the monitor (zero before its first tick).
func (s *Service) Container() CgroupSample { return s.mon.Container() }
