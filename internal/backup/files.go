package backup

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// sitesWalk adds the files of the given sites to w (Ruling 1, 5). A site directory that is gone, and names and file
// types that a restore would refuse, are skipped and returned as missing lines; a link that a restore would refuse
// fails the backup ("site <id>: link leaves the site").
func sitesWalk(w *Writer, dataDir string, ids []string) (SitesInfo, []string, error) {
	var info SitesInfo
	var missing []string
	for _, id := range ids {
		if !siteIDRe.MatchString(id) {
			missing = append(missing, "sites/"+id+": not a site id")
			continue
		}
		root, err := os.OpenRoot(filepath.Join(dataDir, "sites", id))
		if err != nil {
			missing = append(missing, "sites/"+id+": directory is missing")
			continue
		}
		err = walkSite(w, root, id, &info, &missing)
		_ = root.Close()
		if err != nil {
			return info, missing, err
		}
		info.Sites++
	}
	return info, missing, nil
}

func archivable(rel string) bool {
	if len(rel) > 3000 || strings.ContainsAny(rel, "\\\x00") {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if len(seg) > maxSegmentLen {
			return false
		}
	}
	return true
}

func walkSite(w *Writer, root *os.Root, id string, info *SitesInfo, missing *[]string) error {
	base := "files/sites/" + id
	skip := func(rel, why string) { *missing = append(*missing, "sites/"+id+"/"+rel+": "+why) }
	return fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			if rel == "." {
				return err
			}
			skip(rel, "unreadable")
			return nil
		}
		if rel == ".tmp" {
			return fs.SkipDir
		}
		name := base
		if rel != "." {
			if !archivable(rel) {
				skip(rel, "name not supported")
				return fs.SkipDir
			}
			name = base + "/" + rel
		}
		switch {
		case d.IsDir():
			return w.Dir(name)
		case d.Type()&fs.ModeSymlink != 0:
			target, err := root.Readlink(rel)
			if err != nil {
				skip(rel, "unreadable link")
				return nil
			}
			// the reader's rules (checkLink), followed through the site: a link a restore would refuse fails the
			// backup instead of writing an archive that cannot be restored
			if err := checkLink(root, rel, target); err != nil {
				return fmt.Errorf("site %s: %w", id, err)
			}
			return w.Symlink(name, target)
		case d.Type().IsRegular():
			f, err := root.Open(rel)
			if err != nil {
				skip(rel, "removed during the backup")
				return nil
			}
			defer f.Close()
			st, err := f.Stat()
			if err != nil || !st.Mode().IsRegular() {
				skip(rel, "not a regular file")
				return nil
			}
			if err := w.File(name, st.Size(), io.LimitReader(f, st.Size())); err != nil {
				return err
			}
			info.Files++
			info.Bytes += st.Size()
			return nil
		default:
			skip(rel, "file type not supported")
			return nil
		}
	})
}

// dirBytes sums the regular file sizes below dir, ignoring errors (estimate only).
func dirBytes(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && d.Name() == ".tmp" {
			return fs.SkipDir
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}
