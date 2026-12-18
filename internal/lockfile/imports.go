package lockfile

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"
	"syscall"
)

// Usage tells whether the project's own source files import a package (P18 import check). It is a hint, never proof:
// it never hides a finding.
const (
	UsageImported    = "imported"     // an own source file imports or requires the package (or a subpath of it)
	UsageNotImported = "not_imported" // no own source file imports it: pulled in by other packages, or unused
	UsageUnknown     = "unknown"      // no sources were read (uploaded built sites), or a limit was hit
)

// Limits of the source scan; hitting one makes every package of the version unknown.
const (
	MaxSourceFiles     = 20000
	MaxSourceBytes     = 64 << 20
	MaxSourceFileBytes = 1 << 20
	maxWalkEntries     = 200000 // folders and files looked at (the files skipped by extension included)
	maxAutoloadBytes   = MaxFileBytes
	installedJSON      = "vendor/composer/installed.json"
)

var (
	jsExts = map[string]bool{".js": true, ".mjs": true, ".cjs": true, ".jsx": true, ".ts": true, ".tsx": true,
		".vue": true, ".svelte": true, ".astro": true}
	// import … from 'x', export … from 'x', import 'x', import('x'), require('x'). Comments and strings that look
	// like an import count too: that only errs towards "imported".
	jsImportRe = regexp.MustCompile(`\b(?:from|import|require)\s*\(?\s*['"]([^'"\r\n]{1,300})['"]`)
	// use statements (also group use, use function/const and trait use).
	phpUseRe = regexp.MustCompile(`(?m)^\s*use\s+(?:function\s+|const\s+)?([^;]{1,1000});`)
	// fully qualified names: \Vendor\Package\Class
	phpFQRe   = regexp.MustCompile(`\\([A-Za-z_][A-Za-z0-9_]*(?:\\[A-Za-z_][A-Za-z0-9_]*)*)`)
	phpNameRe = regexp.MustCompile(`^\\?[A-Za-z_][A-Za-z0-9_]*(?:\\[A-Za-z_][A-Za-z0-9_]*)*`)
)

// Imports is the result of scanning a project's own source files.
type Imports struct {
	// Complete: every own source file was read within the limits. When false nothing else is set and every package
	// is unknown.
	Complete bool
	Reason   string              // why it is not complete (log text, no paths)
	JS       map[string]bool     // npm package names imported by JS/TS files
	PHP      map[string]bool     // qualified names (lower case, no leading "\") used by PHP files
	Autoload map[string][]string // composer package -> psr-4/psr-0 prefixes from vendor/composer/installed.json; nil = absent
}

// tree is the read side of a source tree: a version folder (os.Root) or a git commit tree (fs.FS).
type tree interface {
	readDir(p string) ([]fs.DirEntry, error)
	// readFile reads a regular file of at most limit bytes; errFileTooLarge when it is larger.
	readFile(p string, limit int64) ([]byte, error)
}

var errFileTooLarge = errors.New("file too large")

type fsTree struct{ fsys fs.FS }

func (t fsTree) readDir(p string) ([]fs.DirEntry, error) { return fs.ReadDir(t.fsys, p) }

func (t fsTree) readFile(p string, limit int64) ([]byte, error) {
	fi, err := fs.Lstat(t.fsys, p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New(errNotRegular)
	}
	if fi.Size() > limit {
		return nil, errFileTooLarge
	}
	f, err := t.fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, limit)
}

// rootTree reads a version folder like FindDir: inside os.Root, O_NONBLOCK (a file swapped for a FIFO must not block
// the security worker), regular single-link files only.
type rootTree struct{ r *os.Root }

func (t rootTree) readDir(p string) ([]fs.DirEntry, error) {
	f, err := t.r.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.ReadDir(-1)
}

func (t rootTree) readFile(p string, limit int64) ([]byte, error) {
	f, err := t.r.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New(errNotRegular)
	}
	if linkCount(fi) > 1 {
		return nil, errors.New(errHardLinks)
	}
	if fi.Size() > limit {
		return nil, errFileTooLarge
	}
	return readLimited(f, limit)
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errFileTooLarge
	}
	return data, nil
}

// ScanImportsFS scans the own source files of a git commit tree below root (P18). skip lists folders (relative to the
// tree root) that are not own sources, e.g. the build output folder.
func ScanImportsFS(fsys fs.FS, root string, skip ...string) *Imports {
	root = path.Clean(root)
	if root == "" || !fs.ValidPath(root) {
		return &Imports{Reason: "invalid folder"}
	}
	return scanImports(fsTree{fsys}, root, skip)
}

// ScanImportsDir scans the own source files of an app version folder; the folder itself must not be a symlink.
func ScanImportsDir(dir string) *Imports {
	lst, err := os.Lstat(dir)
	if err != nil || !lst.IsDir() {
		return &Imports{Reason: "version folder unreadable"}
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return &Imports{Reason: "version folder unreadable"}
	}
	defer r.Close()
	if st, err := r.Stat("."); err != nil || !os.SameFile(lst, st) {
		return &Imports{Reason: "version folder unreadable"}
	}
	return scanImports(rootTree{r}, ".", nil)
}

func scanImports(t tree, root string, skip []string) *Imports {
	skipSet := map[string]bool{}
	for _, s := range skip {
		if s = path.Clean(s); s != "." && s != root && fs.ValidPath(s) {
			skipSet[s] = true
		}
	}
	imp := &Imports{JS: map[string]bool{}, PHP: map[string]bool{}}
	fail := func(reason string) *Imports { return &Imports{Reason: reason} }
	var files, entries int
	var total int64
	stack := []string{root}
	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		list, err := t.readDir(dir)
		if err != nil {
			return fail("a source folder is unreadable")
		}
		for _, e := range list {
			if entries++; entries > maxWalkEntries {
				return fail("more than 200000 files and folders")
			}
			name := e.Name()
			p := path.Join(dir, name)
			switch typ := e.Type(); {
			case typ.IsDir():
				if strings.HasPrefix(name, ".") || name == "node_modules" || name == "vendor" || skipSet[p] {
					continue
				}
				stack = append(stack, p)
			case typ.IsRegular():
				ext := path.Ext(name)
				js, php := jsExts[ext], ext == ".php"
				if !js && !php {
					continue
				}
				if files++; files > MaxSourceFiles {
					return fail("more than 20000 source files")
				}
				data, err := t.readFile(p, min(MaxSourceFileBytes, MaxSourceBytes-total))
				if errors.Is(err, errFileTooLarge) {
					return fail("a source file is larger than 1 MiB or all sources are larger than 64 MiB")
				}
				if err != nil {
					return fail("a source file is unreadable")
				}
				total += int64(len(data))
				if js {
					jsImports(data, imp.JS)
				} else {
					phpNames(data, imp.PHP)
				}
			}
		}
	}
	if data, err := t.readFile(path.Join(root, installedJSON), maxAutoloadBytes); err == nil {
		imp.Autoload = ComposerAutoload(data)
	}
	imp.Complete = true
	return imp
}

// jsImports adds the package names of the bare import specifiers in data to out.
func jsImports(data []byte, out map[string]bool) {
	for _, m := range jsImportRe.FindAllSubmatch(data, -1) {
		if name := npmPackageOf(string(m[1])); name != "" {
			out[name] = true
		}
	}
}

// npmPackageOf returns the package name of an import specifier ("@scope/name/sub" → "@scope/name", "name/sub" →
// "name"); "" for relative paths, URLs, node: builtins, subpath imports (#x) and aliases like "@/x" or "~/x".
func npmPackageOf(spec string) string {
	if spec == "" || strings.ContainsAny(spec, ": \t\\") || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") ||
		strings.HasPrefix(spec, "#") || strings.HasPrefix(spec, "~") {
		return ""
	}
	parts := strings.SplitN(spec, "/", 3)
	if strings.HasPrefix(spec, "@") {
		if len(parts) < 2 || len(parts[0]) < 2 || parts[1] == "" {
			return ""
		}
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

// phpNames adds the qualified names of use statements and fully qualified names in data to out (lower case, no
// leading "\").
func phpNames(data []byte, out map[string]bool) {
	add := func(n string) {
		n = strings.TrimPrefix(strings.TrimSpace(n), `\`)
		if m := phpNameRe.FindString(n); m != "" {
			out[strings.ToLower(m)] = true
		}
	}
	for _, m := range phpUseRe.FindAllSubmatch(data, -1) {
		body := string(m[1])
		if open := strings.IndexByte(body, '{'); open >= 0 { // group use: Prefix\{A, B as C}
			prefix := strings.TrimSpace(body[:open])
			inner := strings.TrimSuffix(strings.TrimSpace(body[open+1:]), "}")
			for _, item := range strings.Split(inner, ",") {
				item = strings.TrimSpace(item)
				item = strings.TrimPrefix(strings.TrimPrefix(item, "function "), "const ")
				if item != "" {
					add(prefix + item)
				}
			}
			continue
		}
		for _, item := range strings.Split(body, ",") {
			add(item)
		}
	}
	for _, m := range phpFQRe.FindAllSubmatch(data, -1) {
		out[strings.ToLower(string(m[1]))] = true
	}
}

// ComposerAutoload reads the psr-4 and psr-0 prefixes per package (lower-case name) from a composer.lock or a
// vendor/composer/installed.json (Composer 1 list or Composer 2 object). Packages without such prefixes (classmap or
// files autoload only) are left out; invalid JSON gives nil.
func ComposerAutoload(data []byte) map[string][]string {
	type pkg struct {
		Name     string `json:"name"`
		Autoload struct {
			PSR4 json.RawMessage `json:"psr-4"`
			PSR0 json.RawMessage `json:"psr-0"`
		} `json:"autoload"`
	}
	var lists [][]pkg
	var obj struct {
		Packages    []pkg `json:"packages"`
		PackagesDev []pkg `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &obj); err == nil {
		lists = append(lists, obj.Packages, obj.PackagesDev)
	} else {
		var list []pkg
		if err := json.Unmarshal(data, &list); err != nil {
			return nil
		}
		lists = append(lists, list)
	}
	out := map[string][]string{}
	for _, list := range lists {
		for _, p := range list {
			if p.Name == "" {
				continue
			}
			var keys []string
			for _, raw := range []json.RawMessage{p.Autoload.PSR4, p.Autoload.PSR0} {
				var m map[string]json.RawMessage
				if json.Unmarshal(raw, &m) != nil {
					continue
				}
				for k := range m {
					if k = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(k), `\`)); k != "" {
						keys = append(keys, k)
					}
				}
			}
			if len(keys) > 0 {
				name := strings.ToLower(p.Name)
				out[name] = append(out[name], keys...)
			}
		}
	}
	return out
}

// phpPrefixes returns the prefixes a qualified name can match: every namespace part followed by "\" or "_" (PSR-0
// underscore classes), and the whole name followed by both.
func phpPrefixes(name string) []string {
	var out []string
	for i := 0; i < len(name); i++ {
		if name[i] == '\\' || name[i] == '_' {
			out = append(out, name[:i+1])
		}
	}
	return append(out, name+`\`, name+"_")
}

// MarkUsage sets Package.Usage in inv from imp (nil or incomplete: nothing is set, every package stays unknown).
// npm packages are imported when a JS/TS file imports them. A Packagist package is imported when a PHP name starts
// with one of its psr-4/psr-0 prefixes; the prefixes come from vendor/composer/installed.json or, when the sources
// have none (git trees), from a composer.lock in files. A Packagist package without such prefixes stays unknown.
func MarkUsage(inv *Inventory, imp *Imports, files []File) {
	if imp == nil || !imp.Complete {
		return
	}
	autoload := imp.Autoload
	if autoload == nil {
		for _, f := range files {
			if path.Base(f.Path) == "composer.lock" && f.Data != nil {
				for name, keys := range ComposerAutoload(f.Data) {
					if autoload == nil {
						autoload = map[string][]string{}
					}
					autoload[name] = append(autoload[name], keys...)
				}
			}
		}
	}
	byPrefix := map[string][]string{}
	for name, keys := range autoload {
		for _, k := range keys {
			if !strings.HasSuffix(k, `\`) && !strings.HasSuffix(k, "_") {
				byPrefix[k+`\`] = append(byPrefix[k+`\`], name)
				byPrefix[k+"_"] = append(byPrefix[k+"_"], name)
				continue
			}
			byPrefix[k] = append(byPrefix[k], name)
		}
	}
	phpUsed := map[string]bool{}
	if len(byPrefix) > 0 {
		for n := range imp.PHP {
			for _, pre := range phpPrefixes(n) {
				for _, name := range byPrefix[pre] {
					phpUsed[name] = true
				}
			}
		}
	}
	for i := range inv.Packages {
		p := &inv.Packages[i]
		switch p.Ecosystem {
		case NPM:
			p.Usage = UsageNotImported
			if imp.JS[p.Name] {
				p.Usage = UsageImported
			}
		case Packagist:
			if _, ok := autoload[p.Name]; !ok {
				continue
			}
			p.Usage = UsageNotImported
			if phpUsed[p.Name] {
				p.Usage = UsageImported
			}
		}
	}
}
