package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

// The folders of apps a restore moved aside (Ruling C-1) stay in <data>/restore/orphaned-apps-<time> until the owner
// deletes them (P18). Their app folders hold files of the app uids, which npme can neither measure nor remove itself:
// OrphanFiles does that as the app uids (sandbox du and clean).

// OrphanFiles measures and removes a folder of moved app folders. The apps service implements it.
type OrphanFiles interface {
	// Usage returns the bytes below root; complete is false when a part could not be measured.
	Usage(ctx context.Context, root string) (bytes int64, complete bool)
	// Remove removes root and everything below it.
	Remove(ctx context.Context, root string) error
}

var orphanedRe = regexp.MustCompile(`^orphaned-apps-(\d{8}T\d{6}Z)$`)

// OrphanedDir is one folder of moved app folders.
type OrphanedDir struct {
	Name         string    // orphaned-apps-<time>
	Path         string    // <data>/restore/<name>
	At           time.Time // the time of the restore request
	Apps         []string  // the app IDs (folder names)
	SizeBytes    int64
	SizeComplete bool
}

// ListOrphaned lists the folders of moved app folders, newest first, with their size.
func (s *Service) ListOrphaned(ctx context.Context) ([]OrphanedDir, error) {
	dir := s.o.Engine.restoreDir()
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []OrphanedDir
	for _, d := range ents {
		if o, ok := s.orphaned(ctx, dir, d); ok {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

func (s *Service) orphaned(ctx context.Context, dir string, d fs.DirEntry) (OrphanedDir, bool) {
	m := orphanedRe.FindStringSubmatch(d.Name())
	if m == nil || !d.IsDir() {
		return OrphanedDir{}, false
	}
	o := OrphanedDir{Name: d.Name(), Path: filepath.Join(dir, d.Name()), Apps: []string{}}
	o.At, _ = time.Parse(nameTimeLayout, m[1])
	if ents, err := os.ReadDir(o.Path); err == nil {
		for _, e := range ents {
			o.Apps = append(o.Apps, e.Name())
		}
	}
	if s.o.Orphans != nil {
		o.SizeBytes, o.SizeComplete = s.o.Orphans.Usage(ctx, o.Path)
	} else {
		o.SizeBytes, o.SizeComplete = plainUsage(o.Path)
	}
	return o, true
}

// DeleteOrphaned deletes one folder of moved app folders (ErrNotFound for another name). A dry run only checks.
func (s *Service) DeleteOrphaned(ctx context.Context, a Actor, name string, dryRun bool) (OrphanedDir, error) {
	if !orphanedRe.MatchString(name) {
		return OrphanedDir{}, ErrNotFound
	}
	dir := s.o.Engine.restoreDir()
	fi, err := os.Lstat(filepath.Join(dir, name))
	if err != nil || !fi.IsDir() {
		return OrphanedDir{}, ErrNotFound
	}
	o, _ := s.orphaned(ctx, dir, fs.FileInfoToDirEntry(fi))
	if dryRun {
		return o, nil
	}
	if s.o.Orphans != nil {
		err = s.o.Orphans.Remove(ctx, o.Path)
	} else {
		err = os.RemoveAll(o.Path)
	}
	if err != nil {
		return OrphanedDir{}, err
	}
	s.record(ctx, a.Principal, a.IP, "backup.orphaned_apps_deleted", "backup", name,
		map[string]any{"name": name, "apps": o.Apps, "size_bytes": o.SizeBytes})
	return o, nil
}

// plainUsage sums what npme can read below root.
func plainUsage(root string) (int64, bool) {
	var n int64
	complete := true
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			complete = false
			return nil
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n, complete
}

// RestoreUnclaimed restores an uploaded backup on an instance without an admin (the setup page, P18): the file is
// stored like an upload (checked with the master key: ErrKeyMismatch), prepared and confirmed at once; npme then
// restarts and comes back with the backup's admin. The caller checked the setup code; Options.Claimed is checked again
// after the upload (ErrClaimed, the uploaded file stays in the list) and before the confirm. RestoreStatus shows the
// progress.
func (s *Service) RestoreUnclaimed(ctx context.Context, a Actor, r io.Reader, size int64, includeAnalytics bool) (Info, error) {
	if _, _, busy := s.Running(); busy {
		return Info{}, ErrBusy
	}
	info, err := s.Upload(ctx, a, r, size)
	if err != nil {
		return Info{}, err
	}
	// the setup code was checked before the upload, which can take long: an admin may exist by now
	if err := s.checkUnclaimed(ctx); err != nil {
		return Info{}, err
	}
	if err := s.prepare(a, info.Name, &autoConfirm{includeAnalytics: includeAnalytics && s.AnalyticsAvailable()}); err != nil {
		return Info{}, err
	}
	return info, nil
}

// checkUnclaimed returns ErrClaimed when the instance has an admin account (or the check fails).
func (s *Service) checkUnclaimed(ctx context.Context) error {
	if s.o.Claimed == nil {
		return nil
	}
	claimed, err := s.o.Claimed(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrClaimed, err)
	}
	if claimed {
		return ErrClaimed
	}
	return nil
}
