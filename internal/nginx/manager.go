package nginx

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pmezard/go-difflib/difflib"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
)

const keepGenerations = 3

// Generation is a rendered, tested config directory that is not yet active.
type Generation struct {
	Dir  string // absolute
	Diff string // unified diff against the current generation
}

// Manager writes config generations below dir and switches the "current" symlink.
type Manager struct {
	dir     string
	tester  Tester
	mu      sync.Mutex
	counter int
}

// NewManager uses dir (<data>/nginx). A leftover current.tmp from a crashed swap is removed.
func NewManager(dir string, t Tester) *Manager {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	_ = os.Remove(filepath.Join(dir, "current.tmp"))
	return &Manager{dir: dir, tester: t}
}

// CurrentConf is the path of the active nginx.conf.
func (m *Manager) CurrentConf() string { return filepath.Join(m.dir, "current", "nginx.conf") }

func (m *Manager) gensDir() string { return filepath.Join(m.dir, "gens") }

// Prepare creates a new generation directory, renders into it and runs the config test.
// On any error the directory is removed again.
func (m *Manager) Prepare(ctx context.Context, render func(genDir string) (Files, error)) (*Generation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := os.MkdirAll(m.gensDir(), 0o700); err != nil {
		return nil, err
	}
	// apps mode: nginx runs as its own user and reads the generations through the nginx group
	for _, d := range []string{m.dir, m.gensDir()} {
		if err := nginxuser.Grant(d, nginxuser.ReadDir); err != nil {
			return nil, err
		}
	}
	m.counter++
	genDir := filepath.Join(m.gensDir(), fmt.Sprintf("%d-%d", time.Now().UnixMilli(), m.counter))
	if err := os.Mkdir(genDir, 0o700); err != nil {
		return nil, err
	}
	if err := nginxuser.Grant(genDir, nginxuser.ReadDir); err != nil {
		_ = os.RemoveAll(genDir)
		return nil, err
	}
	g, err := m.prepare(ctx, genDir, render)
	if err != nil {
		_ = os.RemoveAll(genDir)
		return nil, err
	}
	return g, nil
}

// RenderError is a failure to render the config (model or template error), before nginx -t ran. Its text is the
// text of Err.
type RenderError struct{ Err error }

func (e *RenderError) Error() string { return e.Err.Error() }
func (e *RenderError) Unwrap() error { return e.Err }

func (m *Manager) prepare(ctx context.Context, genDir string, render func(string) (Files, error)) (*Generation, error) {
	files, err := render(genDir)
	if err != nil {
		return nil, &RenderError{Err: err}
	}
	for rel, content := range files {
		if !filepath.IsLocal(rel) {
			return nil, fmt.Errorf("nginx: refusing to write %q outside the generation", rel)
		}
		p := filepath.Join(genDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, err
		}
		if err := nginxuser.Grant(filepath.Dir(p), nginxuser.ReadDir); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, content, 0o600); err != nil {
			return nil, err
		}
		if err := nginxuser.Grant(p, nginxuser.ReadFile); err != nil {
			return nil, err
		}
	}
	if err := m.tester.Test(ctx, filepath.Join(genDir, "nginx.conf")); err != nil {
		return nil, err
	}
	return &Generation{Dir: genDir, Diff: m.diff(genDir, files)}, nil
}

// currentDir returns the absolute dir of the active generation, or "".
func (m *Manager) currentDir() string {
	target, err := os.Readlink(filepath.Join(m.dir, "current"))
	if err != nil {
		return ""
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(m.dir, target)
	}
	return filepath.Clean(target)
}

func readGeneration(dir string) (Files, error) {
	files := Files{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		files[filepath.ToSlash(rel)] = b
		return nil
	})
	return files, err
}

// diff builds the unified diff of the new files against the current generation. The generation dir is
// part of include paths, so it is replaced by a placeholder on both sides.
func (m *Manager) diff(newDir string, newFiles Files) string {
	var old Files
	oldDir := m.currentDir()
	if oldDir != "" {
		old, _ = readGeneration(oldDir) // best effort: the diff is informational
	}
	return diffFiles(old, oldDir, newFiles, newDir)
}

// diffFiles builds the unified diff of newFiles against old. oldDir and newDir are replaced by a placeholder.
func diffFiles(old Files, oldDir string, newFiles Files, newDir string) string {
	norm := func(b []byte, dir string) string {
		if dir == "" {
			return string(b)
		}
		return strings.ReplaceAll(string(b), dir, "<gen>")
	}
	names := make([]string, 0, len(newFiles)+len(old))
	for n := range newFiles {
		names = append(names, n)
	}
	for n := range old {
		if _, ok := newFiles[n]; !ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)

	var out strings.Builder
	for _, n := range names {
		nb, inNew := newFiles[n]
		ob, inOld := old[n]
		if strings.HasPrefix(n, "htpasswd/") {
			switch {
			case inNew && !inOld:
				fmt.Fprintf(&out, "%s: (added)\n", n)
			case !inNew && inOld:
				fmt.Fprintf(&out, "%s: (removed)\n", n)
			case !bytes.Equal(nb, ob):
				fmt.Fprintf(&out, "%s: (changed)\n", n)
			}
			continue
		}
		a, b := "", ""
		if inOld {
			a = norm(ob, oldDir)
		}
		if inNew {
			b = norm(nb, newDir)
		}
		if inOld && inNew && a == b {
			continue
		}
		text, err := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
			A:        difflib.SplitLines(a),
			B:        difflib.SplitLines(b),
			FromFile: "a/" + n,
			ToFile:   "b/" + n,
			Context:  3,
		})
		if err != nil {
			continue
		}
		out.WriteString(text)
	}
	return out.String()
}

// Activate points "current" at g (atomic rename of a symlink) and prunes old generations.
func (m *Manager) Activate(g *Generation) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	rel, err := filepath.Rel(m.dir, g.Dir)
	if err != nil || filepath.Dir(rel) != "gens" {
		return fmt.Errorf("nginx: %q is not a generation of %s", g.Dir, m.dir)
	}
	if _, err := os.Stat(g.Dir); err != nil {
		return fmt.Errorf("nginx: generation %s: %w", g.Dir, err)
	}
	tmp := filepath.Join(m.dir, "current.tmp")
	_ = os.Remove(tmp)
	if err := os.Symlink(filepath.ToSlash(rel), tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(m.dir, "current")); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	m.prune()
	return nil
}

type genID struct {
	name    string
	ms, seq int64
}

// prune removes all but the newest generations. The active one is never removed.
func (m *Manager) prune() {
	entries, err := os.ReadDir(m.gensDir())
	if err != nil {
		return
	}
	var gens []genID
	for _, e := range entries {
		ms, seq, ok := strings.Cut(e.Name(), "-")
		a, err1 := strconv.ParseInt(ms, 10, 64)
		b, err2 := strconv.ParseInt(seq, 10, 64)
		if !e.IsDir() || !ok || err1 != nil || err2 != nil {
			continue
		}
		gens = append(gens, genID{e.Name(), a, b})
	}
	slices.SortFunc(gens, func(x, y genID) int {
		if x.ms != y.ms {
			return int(x.ms - y.ms)
		}
		return int(x.seq - y.seq)
	})
	active := filepath.Base(m.currentDir())
	for i := 0; i < len(gens)-keepGenerations; i++ {
		if gens[i].name == active {
			continue
		}
		_ = os.RemoveAll(filepath.Join(m.gensDir(), gens[i].name))
	}
}

// Discard removes a prepared generation that was not activated. The active generation is never removed.
func (m *Manager) Discard(g *Generation) {
	if g == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if filepath.Dir(g.Dir) != m.gensDir() || filepath.Clean(g.Dir) == m.currentDir() {
		return
	}
	_ = os.RemoveAll(g.Dir)
}

// ActiveName returns the name of the active generation, or "" if there is none.
func (m *Manager) ActiveName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	dir := m.currentDir()
	if dir == "" {
		return ""
	}
	return filepath.Base(dir)
}

// ActiveFiles returns the name of the active generation and its files without htpasswd/*. The absolute
// generation dir in the content is replaced by "<gen>", as in the diff. Without an active generation it returns no files.
// Any read error is returned: a partial config is never returned.
func (m *Manager) ActiveFiles() (name string, files Files, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dir := m.currentDir()
	if dir == "" {
		return "", Files{}, nil
	}
	all, err := readGeneration(dir)
	if err != nil {
		return "", nil, err
	}
	files = Files{}
	for rel, b := range all {
		if strings.HasPrefix(rel, "htpasswd/") {
			continue
		}
		files[rel] = []byte(strings.ReplaceAll(string(b), dir, "<gen>"))
	}
	return filepath.Base(dir), files, nil
}
