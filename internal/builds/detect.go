package builds

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"
)

const maxDetectFile = 1 << 20

const composerInstall = "composer install --no-dev --optimize-autoloader"

type fwInfo struct {
	output, dir, start string
}

// frameworks holds the defaults of every framework name Detect can return (also usable as an override).
var frameworks = map[string]fwInfo{
	"static":           {"static", "", ""},
	"vite":             {"static", "dist", ""},
	"astro-static":     {"static", "dist", ""},
	"astro-node":       {"server", "", "node ./dist/server/entry.mjs"},
	"sveltekit-static": {"static", "build", ""},
	"sveltekit-node":   {"server", "", "node build"},
	"nuxt-static":      {"static", ".output/public", ""},
	"nuxt-server":      {"server", "", "node .output/server/index.mjs"},
	"docusaurus":       {"static", "build", ""},
	"vitepress":        {"static", "docs/.vitepress/dist", ""},
	"gatsby":           {"static", "public", ""},
	"cra":              {"static", "build", ""},
	"next-static":      {"static", "out", ""},
	"next-standalone":  {"server", ".next/standalone", ""},
	"next-server":      {"server", "", `node_modules/.bin/next start -H 127.0.0.1 -p "$PORT"`},
	"node":             {"server", "", ""},
	"php":              {"server", "", ""},
	"laravel":          {"server", "", ""},
}

type pkgJSON struct {
	PackageManager  string            `json:"packageManager"`
	Scripts         map[string]string `json:"scripts"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
	Engines         struct {
		Node json.RawMessage `json:"node"`
	} `json:"engines"`
}

func (p *pkgJSON) has(dep string) bool {
	if p == nil {
		return false
	}
	_, a := p.Dependencies[dep]
	_, b := p.DevDependencies[dep]
	return a || b
}

func (p *pkgJSON) script(name string) string {
	if p == nil {
		return ""
	}
	return p.Scripts[name]
}

func (p *pkgJSON) engineNode() string {
	if p == nil {
		return ""
	}
	var s string
	if json.Unmarshal(p.Engines.Node, &s) != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func readText(fsys fs.FS, name string) (string, bool) {
	f, err := fsys.Open(name)
	if err != nil {
		return "", false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	b, err := io.ReadAll(io.LimitReader(f, maxDetectFile))
	if err != nil {
		return "", false
	}
	return string(b), true
}

func isFile(fsys fs.FS, name string) bool {
	st, err := fs.Stat(fsys, name)
	return err == nil && st.Mode().IsRegular()
}

func readFirst(fsys fs.FS, dir string, names ...string) string {
	for _, n := range names {
		if s, ok := readText(fsys, path.Join(dir, n)); ok {
			return s
		}
	}
	return ""
}

func readPackage(fsys fs.FS, dir string) (*pkgJSON, error) {
	s, ok := readText(fsys, path.Join(dir, "package.json"))
	if !ok {
		return nil, nil
	}
	var p pkgJSON
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		return nil, fmt.Errorf("package.json in %q is not valid JSON", dir)
	}
	return &p, nil
}

// ancestors lists dir, its parent ... up to the repository root "".
func ancestors(dir string) []string {
	var out []string
	for {
		out = append(out, dir)
		if dir == "" {
			return out
		}
		if dir = path.Dir(dir); dir == "." {
			dir = ""
		}
	}
}

func cleanDir(s string) string {
	s = path.Clean(strings.TrimSpace(s))
	if s == "." || s == "/" {
		return ""
	}
	return s
}

var (
	lockfiles       = []string{"pnpm-lock.yaml", "bun.lock", "bun.lockb", "yarn.lock", "package-lock.json", "npm-shrinkwrap.json"}
	pmVersionRe     = regexp.MustCompile(`^\d+(\.\d+){0,2}(-[0-9A-Za-z.-]+)?$`)
	lockVersionRe   = regexp.MustCompile(`(?m)^lockfileVersion:\s*['"]?([0-9]+)(?:\.[0-9]+)?`)
	nextOutputRe    = regexp.MustCompile(`output\s*:\s*['"](export|standalone)['"]`)
	astroServerRe   = regexp.MustCompile(`output\s*:\s*['"]server['"]`)
	viteOutDirRe    = regexp.MustCompile(`outDir\s*:\s*['"]([^'"]+)['"]`)
	vitepressDirRe  = regexp.MustCompile(`vitepress\s+build\s+([^\s&|;]+)`)
	pmFromLockfile  = map[string]string{"pnpm-lock.yaml": "pnpm", "bun.lock": "bun", "bun.lockb": "bun", "yarn.lock": "yarn", "package-lock.json": "npm", "npm-shrinkwrap.json": "npm"}
	defaultPMVers   = map[string]string{"pnpm": "10", "yarn": "1.22.22", "yarn-berry": "4", "bun": "1"}
	lockFamily      = map[string]string{"npm": "npm", "pnpm": "pnpm", "bun": "bun", "yarn": "yarn", "yarn-berry": "yarn"}
	errNothingFound = "nothing to build: no package.json, composer.json or index.html in %s"
)

type pmInfo struct {
	name, version, lockDir, lockFamily string
}

// detectPM follows Ruling 8: packageManager field, else the first lockfile from root_dir up, else npm.
func detectPM(fsys fs.FS, root string, notes *[]string) pmInfo {
	info := pmInfo{name: "npm", lockDir: root}
	for _, d := range ancestors(root) {
		var found []string
		for _, l := range lockfiles {
			if isFile(fsys, path.Join(d, l)) {
				found = append(found, l)
			}
		}
		if len(found) == 0 {
			continue
		}
		info.lockDir, info.lockFamily = d, pmFromLockfile[found[0]]
		info.name = info.lockFamily
		if len(found) > 1 {
			*notes = append(*notes, fmt.Sprintf("more than one lockfile found (%s), using %s", strings.Join(found, ", "), found[0]))
		}
		switch found[0] {
		case "pnpm-lock.yaml":
			info.version = "10"
			if s, _ := readText(fsys, path.Join(d, found[0])); s != "" {
				if m := lockVersionRe.FindStringSubmatch(s); m != nil {
					switch m[1] {
					case "6":
						info.version = "8"
					case "5":
						info.version = "7"
					}
				}
			}
		case "yarn.lock":
			if s, _ := readText(fsys, path.Join(d, found[0])); strings.Contains(s, "__metadata:") {
				info.name = "yarn-berry"
			}
		}
		break
	}
	for _, d := range ancestors(root) {
		pkg, err := readPackage(fsys, d)
		if err != nil || pkg == nil || pkg.PackageManager == "" {
			continue
		}
		spec, _, _ := strings.Cut(pkg.PackageManager, "+")
		if spec != pkg.PackageManager {
			*notes = append(*notes, "packageManager hash ignored (npm checks the registry integrity)")
		}
		name, ver, ok := strings.Cut(spec, "@")
		if !ok || !pmVersionRe.MatchString(ver) || (name != "npm" && name != "pnpm" && name != "yarn" && name != "bun") {
			*notes = append(*notes, fmt.Sprintf("packageManager %q is not supported, detected from the lockfile instead", pkg.PackageManager))
			break
		}
		if name == "yarn" && ver[0] != '0' && ver[0] != '1' {
			name = "yarn-berry"
		}
		info.name, info.version = name, ver
		break
	}
	if info.version == "" {
		info.version = defaultPMVers[info.name]
	}
	return info
}

// installCommand is the Node install command of a package manager (hasLock = a lockfile of its family exists).
func installCommand(pm string, hasLock bool) string {
	switch pm {
	case "npm":
		if hasLock {
			return "npm ci --no-audit --no-fund"
		}
		return "npm install --no-audit --no-fund"
	case "pnpm":
		c := "pnpm install --frozen-lockfile"
		if !hasLock {
			c = "pnpm install --no-frozen-lockfile"
		}
		return c + ` --store-dir "$HOME/.pnpm-store" --package-import-method=copy`
	case "yarn":
		if hasLock {
			return `yarn install --frozen-lockfile --cache-folder "$HOME/.yarn-cache"`
		}
		return `yarn install --cache-folder "$HOME/.yarn-cache"`
	case "yarn-berry":
		if hasLock {
			return "yarn install --immutable"
		}
		return "yarn install --no-immutable"
	case "bun":
		if hasLock {
			return "bun install --frozen-lockfile --backend=copyfile"
		}
		return "bun install --backend=copyfile"
	}
	return ""
}

func runScript(pm string) string {
	if pm == "yarn-berry" {
		return "yarn run build"
	}
	return pm + " run build"
}

type detected struct {
	name  string
	dir   *string
	notes []string
}

func ptr(s string) *string { return &s }

func detectFramework(fsys fs.FS, root string, target TargetKind, pkg *pkgJSON, composer bool) detected {
	if composer {
		if isFile(fsys, path.Join(root, "artisan")) {
			return detected{name: "laravel"}
		}
		return detected{name: "php"}
	}
	if pkg != nil {
		build := pkg.script("build")
		switch {
		case pkg.has("next"):
			cfg := readFirst(fsys, root, "next.config.js", "next.config.mjs", "next.config.cjs", "next.config.ts", "next.config.mts")
			if m := nextOutputRe.FindStringSubmatch(cfg); m != nil {
				if m[1] == "export" {
					return detected{name: "next-static"}
				}
				return detected{name: "next-standalone"}
			}
			return detected{name: "next-server"}
		case pkg.has("astro"):
			cfg := readFirst(fsys, root, "astro.config.mjs", "astro.config.js", "astro.config.ts", "astro.config.mts", "astro.config.cjs")
			if pkg.has("@astrojs/node") && astroServerRe.MatchString(cfg) {
				return detected{name: "astro-node"}
			}
			return detected{name: "astro-static"}
		case pkg.has("@sveltejs/kit"):
			switch {
			case pkg.has("@sveltejs/adapter-node"):
				return detected{name: "sveltekit-node"}
			case pkg.has("@sveltejs/adapter-static"):
				return detected{name: "sveltekit-static"}
			}
			return detected{name: "sveltekit-static", notes: []string{"use adapter-static or adapter-node in the SvelteKit config"}}
		case pkg.has("nuxt"):
			if strings.Contains(build, "nuxt generate") {
				return detected{name: "nuxt-static"}
			}
			return detected{name: "nuxt-server"}
		case pkg.has("@docusaurus/core"):
			return detected{name: "docusaurus"}
		case pkg.has("vitepress"):
			dir := "docs"
			if m := vitepressDirRe.FindStringSubmatch(build); m != nil {
				dir = strings.TrimSuffix(strings.TrimPrefix(m[1], "./"), "/")
			}
			return detected{name: "vitepress", dir: ptr(path.Join(dir, ".vitepress/dist"))}
		case pkg.has("gatsby"):
			return detected{name: "gatsby"}
		case pkg.has("react-scripts"):
			return detected{name: "cra"}
		case pkg.has("vite"):
			cfg := readFirst(fsys, root, "vite.config.ts", "vite.config.js", "vite.config.mjs", "vite.config.mts", "vite.config.cjs", "vite.config.cts")
			if m := viteOutDirRe.FindStringSubmatch(cfg); m != nil {
				return detected{name: "vite", dir: ptr(cleanDir(m[1]))}
			}
			return detected{name: "vite"}
		}
		if target == TargetApp && pkg.script("start") != "" {
			return detected{name: "node"}
		}
		return detected{name: "static", dir: ptr("dist"), notes: []string{"output folder guessed: dist"}}
	}
	if isFile(fsys, path.Join(root, "index.html")) {
		return detected{name: "static"}
	}
	return detected{}
}

func nodeSpec(fsys fs.FS, root string, pkg *pkgJSON) (spec, source string) {
	for _, f := range []string{".nvmrc", ".node-version"} {
		for _, d := range ancestors(root) {
			if s, ok := readText(fsys, path.Join(d, f)); ok {
				line, _, _ := strings.Cut(s, "\n")
				line = strings.TrimPrefix(strings.TrimSpace(line), "v")
				if line != "" {
					return line, f
				}
			}
		}
	}
	for _, d := range ancestors(root) {
		p, err := readPackage(fsys, d)
		if err == nil && p != nil && p.engineNode() != "" {
			return p.engineNode(), "engines"
		}
	}
	return "lts/*", "default"
}

func startFor(framework, root string, pkg string, base string) string {
	switch framework {
	case "next-standalone":
		return "node " + path.Join(root, "server.js")
	case "node":
		base = pkg
	}
	if base != "" && root != "" {
		return "cd " + shq(root) + " && " + base
	}
	return base
}

// shq quotes s for /bin/sh.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Detect builds the plan of a commit tree (Ruling 8); o overrides fields afterwards. For a site target with a
// server output it returns the plan together with an error.
func Detect(fsys fs.FS, target TargetKind, o Overrides) (Plan, error) {
	if err := o.Validate(); err != nil {
		return Plan{}, err
	}
	root := ""
	if o.RootDir != nil {
		root = cleanDir(*o.RootDir)
	}
	if root != "" {
		if st, err := fs.Stat(fsys, root); err != nil || !st.IsDir() {
			return Plan{}, invalid("build.root_dir", "folder does not exist in the repository")
		}
	}
	p := Plan{RootDir: root, PackageManager: "none", Output: "static"}
	pkg, err := readPackage(fsys, root)
	if err != nil {
		return Plan{}, err
	}
	composer := isFile(fsys, path.Join(root, "composer.json"))
	det := detectFramework(fsys, root, target, pkg, composer)
	if det.name == "" && o.Framework == nil && o.OutputDir == nil && o.BuildCommand == nil && o.StartCommand == nil {
		return Plan{}, fmt.Errorf(errNothingFound, dirLabel(root))
	}
	p.Notes = append(p.Notes, det.notes...)
	fw := det.name
	if fw == "" {
		fw = "static"
	}
	if o.Framework != nil && *o.Framework != "" {
		fw = *o.Framework
		det.dir = nil
		p.Notes = append(p.Notes, "framework set by you")
	}
	info, known := frameworks[fw]
	if !known {
		info = fwInfo{output: "static"}
	}
	p.Framework, p.Output, p.OutputDir = fw, info.output, info.dir
	if det.dir != nil {
		p.OutputDir = *det.dir
	}
	if fw == "php" || fw == "laravel" {
		p.Composer = true
	}

	// Node part: a package.json, and for Composer projects only with a build script (Laravel + Vite).
	nodePart := pkg != nil && (!composer || pkg.script("build") != "")
	pm := pmInfo{lockDir: root}
	if nodePart {
		pm = detectPM(fsys, root, &p.Notes)
		p.NodeSpec, p.NodeSource = nodeSpec(fsys, root, pkg)
	}
	if o.NodeVersion != nil && *o.NodeVersion != "" {
		p.NodeSpec, p.NodeSource = *o.NodeVersion, "override"
		p.Notes = append(p.Notes, "Node version set by you")
	}
	if o.PackageManager != nil && *o.PackageManager != "" {
		pm.name, pm.version = *o.PackageManager, defaultPMVers[*o.PackageManager]
		p.Notes = append(p.Notes, "package manager set by you")
	}
	if o.PackageManagerVersion != nil && *o.PackageManagerVersion != "" {
		if !pmVersionRe.MatchString(*o.PackageManagerVersion) {
			return Plan{}, invalid("build.package_manager_version", "must look like 9, 9.15 or 9.15.0")
		}
		pm.version = *o.PackageManagerVersion
	}
	if nodePart || (o.PackageManager != nil && *o.PackageManager != "") {
		if pm.name == "" {
			pm.name = "npm"
		}
		p.PackageManager, p.PackageManagerVersion = pm.name, pm.version
		p.InstallDir = pm.lockDir
		if pm.name != "none" {
			p.InstallCommand = installCommand(pm.name, lockFamily[pm.name] == pm.lockFamily && pm.lockFamily != "")
			if pkg.script("build") != "" {
				p.BuildCommand = runScript(pm.name)
			}
		}
	}
	if composer && !nodePart {
		p.InstallCommand = composerInstall
		p.InstallDir = root
	}
	switch fw {
	case "laravel":
		if p.BuildCommand != "" {
			p.BuildCommand += " && "
		}
		p.BuildCommand += "php artisan storage:link"
	}
	nodeStart := ""
	if pm.name != "" && pm.name != "none" {
		nodeStart = pm.name + " start"
		if pm.name == "yarn-berry" {
			nodeStart = "yarn start"
		}
	}
	p.StartCommand = startFor(fw, root, nodeStart, info.start)

	if o.InstallCommand != nil {
		p.InstallCommand, p.Composer = *o.InstallCommand, false
		p.Notes = append(p.Notes, "install command set by you")
	}
	if o.BuildCommand != nil {
		p.BuildCommand = *o.BuildCommand
		p.Notes = append(p.Notes, "build command set by you")
	}
	if o.OutputDir != nil {
		p.OutputDir = cleanDir(*o.OutputDir)
		p.Notes = append(p.Notes, "output folder set by you")
	}
	if o.StartCommand != nil {
		p.StartCommand = *o.StartCommand
		p.Notes = append(p.Notes, "start command set by you")
	}

	switch {
	case target == TargetSite && p.Output == "server":
		return p, fmt.Errorf("This project needs a server (%s). Connect the repository to an app instead, or override framework/output.", p.Framework)
	case target == TargetApp && p.Output == "static":
		p.Notes = append(p.Notes, "the app runs its start command; a static output needs a site")
	}
	return p, nil
}

func dirLabel(root string) string {
	if root == "" {
		return "the repository root"
	}
	return root
}
