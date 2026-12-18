package sites

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// File layout under Options.Dir (Ruling 3):
//
//	.tmp/                      spool files and extractions in progress (0700, emptied by Load)
//	<site id>/versions/<id>/   one immutable directory per stored version
//	<site id>/current          relative symlink "versions/<id>" to the active version
//	<site id>/previews/<slug>  relative symlink "../versions/<id>" to a preview version
//	<site id>/.deleted         Delete marks the folder before its row goes; Load removes only marked folders without
//	                           a row (a marker next to a row is stale and removed by syncSite)
//
// Every path is built from IDs that come from the database, never from client input.
type layout struct{ dir string }

const (
	tmpName      = ".tmp"
	currentName  = "current"
	versionsName = "versions"
	previewsName = "previews"
	deletedName  = ".deleted"
)

func (l layout) tmp() string                 { return filepath.Join(l.dir, tmpName) }
func (l layout) site(id string) string       { return filepath.Join(l.dir, id) }
func (l layout) versions(id string) string   { return filepath.Join(l.dir, id, versionsName) }
func (l layout) version(id, v string) string { return filepath.Join(l.dir, id, versionsName, v) }
func (l layout) current(id string) string    { return filepath.Join(l.dir, id, currentName) }

// hasVersion reports whether the directory of a version exists.
func (l layout) hasVersion(siteID, versionID string) bool {
	fi, err := os.Lstat(l.version(siteID, versionID))
	return err == nil && fi.IsDir()
}

// swapCurrent points <site>/current at versions/<versionID> with one rename over the old link (atomic for
// nginx: a request sees the old or the new version, never none). An empty versionID removes the link.
func (l layout) swapCurrent(siteID, versionID string) error {
	cur := l.current(siteID)
	if versionID == "" {
		if err := os.Remove(cur); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("sites: remove current: %w", err)
		}
		return nil
	}
	tmp := filepath.Join(l.site(siteID), ".current-"+rand.Text())
	if err := os.Symlink(versionsName+"/"+versionID, tmp); err != nil {
		return storageErr(fmt.Errorf("sites: create link: %w", err))
	}
	if err := os.Rename(tmp, cur); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("sites: switch current: %w", err)
	}
	return nil
}

// currentTarget returns the target of <site>/current, "" when it is missing or not a link.
func (l layout) currentTarget(siteID string) string {
	t, err := os.Readlink(l.current(siteID))
	if err != nil {
		return ""
	}
	return t
}

// clearDir removes everything inside dir (dir stays).
func clearDir(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range ents {
		errs = append(errs, os.RemoveAll(filepath.Join(dir, e.Name())))
	}
	return errors.Join(errs...)
}

func (l layout) previews(id string) string      { return filepath.Join(l.dir, id, previewsName) }
func (l layout) preview(id, slug string) string { return filepath.Join(l.dir, id, previewsName, slug) }

// swapPreview points <site>/previews/<slug> at versions/<versionID> (one rename over the old link). An empty
// versionID removes the link.
func (l layout) swapPreview(siteID, slug, versionID string) error {
	link := l.preview(siteID, slug)
	if versionID == "" {
		if err := os.Remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("sites: remove preview link: %w", err)
		}
		return nil
	}
	if err := os.MkdirAll(l.previews(siteID), 0o755); err != nil {
		return storageErr(fmt.Errorf("sites: create %s: %w", l.previews(siteID), err))
	}
	tmp := filepath.Join(l.site(siteID), ".preview-"+rand.Text())
	if err := os.Symlink("../"+versionsName+"/"+versionID, tmp); err != nil {
		return storageErr(fmt.Errorf("sites: create link: %w", err))
	}
	if err := os.Rename(tmp, link); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("sites: switch preview: %w", err)
	}
	return nil
}

// previewTarget returns the target of <site>/previews/<slug>, "" when it is missing or not a link.
func (l layout) previewTarget(siteID, slug string) string {
	t, err := os.Readlink(l.preview(siteID, slug))
	if err != nil {
		return ""
	}
	return t
}
