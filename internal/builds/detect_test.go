package builds

import (
	"strings"
	"testing"
	"testing/fstest"
)

func files(kv ...string) fstest.MapFS {
	m := fstest.MapFS{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = &fstest.MapFile{Data: []byte(kv[i+1])}
	}
	return m
}

func TestDetect(t *testing.T) {
	vite := `{"scripts":{"build":"vite build"},"devDependencies":{"vite":"6"}}`
	str := func(s string) *string { return &s }
	tests := []struct {
		name   string
		fs     fstest.MapFS
		target TargetKind
		o      Overrides
		errHas string
		check  func(t *testing.T, p Plan)
	}{
		{name: "vite npm", fs: files("package.json", vite, "package-lock.json", "{}"), target: TargetSite,
			check: func(t *testing.T, p Plan) {
				eq(t, p.PackageManager, "npm")
				eq(t, p.InstallCommand, "npm ci --no-audit --no-fund")
				eq(t, p.BuildCommand, "npm run build")
				eq(t, p.OutputDir, "dist")
				eq(t, p.Output, "static")
				eq(t, p.NodeSource, "default")
			}},
		{name: "vite outDir", fs: files("package.json", vite, "vite.config.ts", "export default { build: { outDir: 'public-build' } }"), target: TargetSite,
			check: func(t *testing.T, p Plan) { eq(t, p.OutputDir, "public-build") }},
		{name: "next standalone", fs: files("package.json", `{"scripts":{"build":"next build"},"dependencies":{"next":"15"}}`,
			"next.config.mjs", "export default { output: 'standalone' }"), target: TargetApp,
			check: func(t *testing.T, p Plan) {
				eq(t, p.Framework, "next-standalone")
				eq(t, p.Output, "server")
				eq(t, p.StartCommand, "node server.js")
			}},
		{name: "next standalone in monorepo", fs: files("package.json", `{"private":true}`, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n",
			"apps/web/package.json", `{"scripts":{"build":"next build"},"dependencies":{"next":"15"}}`,
			"apps/web/next.config.js", `module.exports = { output: "standalone" }`), target: TargetApp, o: Overrides{RootDir: str("apps/web")},
			check: func(t *testing.T, p Plan) {
				eq(t, p.InstallDir, "")
				eq(t, p.StartCommand, "node apps/web/server.js")
				eq(t, p.PackageManager, "pnpm")
			}},
		{name: "next export", fs: files("package.json", `{"scripts":{"build":"next build"},"dependencies":{"next":"15"}}`,
			"next.config.js", `module.exports = { output: "export" }`), target: TargetSite,
			check: func(t *testing.T, p Plan) { eq(t, p.OutputDir, "out"); eq(t, p.Output, "static") }},
		{name: "next server on site", fs: files("package.json", `{"dependencies":{"next":"15"}}`), target: TargetSite,
			errHas: "This project needs a server (next-server)",
			check:  func(t *testing.T, p Plan) { eq(t, p.Output, "server") }},
		{name: "astro", fs: files("package.json", `{"scripts":{"build":"astro build"},"dependencies":{"astro":"5"}}`), target: TargetSite,
			check: func(t *testing.T, p Plan) { eq(t, p.OutputDir, "dist") }},
		{name: "astro node", fs: files("package.json", `{"scripts":{"build":"astro build"},"dependencies":{"astro":"5","@astrojs/node":"9"}}`,
			"astro.config.mjs", "export default { output: 'server' }"), target: TargetApp,
			check: func(t *testing.T, p Plan) { eq(t, p.StartCommand, "node ./dist/server/entry.mjs") }},
		{name: "sveltekit static", fs: files("package.json", `{"scripts":{"build":"vite build"},"devDependencies":{"@sveltejs/kit":"2","@sveltejs/adapter-static":"3","vite":"6"}}`), target: TargetSite,
			check: func(t *testing.T, p Plan) { eq(t, p.OutputDir, "build") }},
		{name: "nuxt generate", fs: files("package.json", `{"scripts":{"build":"nuxt generate"},"dependencies":{"nuxt":"3"}}`), target: TargetSite,
			check: func(t *testing.T, p Plan) { eq(t, p.OutputDir, ".output/public") }},
		{name: "cra", fs: files("package.json", `{"scripts":{"build":"react-scripts build"},"dependencies":{"react-scripts":"5"}}`), target: TargetSite,
			check: func(t *testing.T, p Plan) { eq(t, p.OutputDir, "build") }},
		{name: "pnpm lock v9", fs: files("package.json", vite, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n"), target: TargetSite,
			check: func(t *testing.T, p Plan) {
				eq(t, p.PackageManager, "pnpm")
				eq(t, p.PackageManagerVersion, "10")
				eq(t, p.InstallCommand, `pnpm install --frozen-lockfile --store-dir "$HOME/.pnpm-store" --package-import-method=copy`)
			}},
		{name: "packageManager hash", fs: files("package.json", `{"packageManager":"pnpm@9.15.0+sha512.abc","scripts":{"build":"x"},"devDependencies":{"vite":"6"}}`), target: TargetSite,
			check: func(t *testing.T, p Plan) {
				eq(t, p.PackageManagerVersion, "9.15.0")
				if !strings.Contains(strings.Join(p.Notes, "|"), "hash") {
					t.Errorf("no hash note: %v", p.Notes)
				}
			}},
		{name: "yarn berry", fs: files("package.json", vite, "yarn.lock", "__metadata:\n  version: 8\n"), target: TargetSite,
			check: func(t *testing.T, p Plan) { eq(t, p.PackageManager, "yarn-berry"); eq(t, p.PackageManagerVersion, "4") }},
		{name: "yarn classic", fs: files("package.json", vite, "yarn.lock", "# yarn lockfile v1\n"), target: TargetSite,
			check: func(t *testing.T, p Plan) { eq(t, p.PackageManager, "yarn"); eq(t, p.PackageManagerVersion, "1.22.22") }},
		{name: "bun", fs: files("package.json", vite, "bun.lock", "{}"), target: TargetSite,
			check: func(t *testing.T, p Plan) { eq(t, p.PackageManager, "bun") }},
		{name: "two lockfiles", fs: files("package.json", vite, "package-lock.json", "{}", "yarn.lock", ""), target: TargetSite,
			check: func(t *testing.T, p Plan) {
				if !strings.Contains(strings.Join(p.Notes, "|"), "more than one lockfile") {
					t.Errorf("no note: %v", p.Notes)
				}
			}},
		{name: "index.html only", fs: files("index.html", "<html></html>"), target: TargetSite,
			check: func(t *testing.T, p Plan) {
				eq(t, p.Framework, "static")
				eq(t, p.InstallCommand, "")
				eq(t, p.BuildCommand, "")
				eq(t, p.OutputDir, "")
			}},
		{name: "php", fs: files("composer.json", "{}", "index.php", ""), target: TargetApp,
			check: func(t *testing.T, p Plan) {
				eq(t, p.Framework, "php")
				eq(t, p.Composer, true)
				eq(t, p.InstallCommand, "composer install --no-dev --optimize-autoloader")
				eq(t, p.BuildCommand, "")
			}},
		{name: "laravel with vite", fs: files("composer.json", "{}", "artisan", "", "package.json", vite, "package-lock.json", "{}"), target: TargetApp,
			check: func(t *testing.T, p Plan) {
				eq(t, p.Framework, "laravel")
				eq(t, p.Composer, true)
				eq(t, p.InstallCommand, "npm ci --no-audit --no-fund")
				eq(t, p.BuildCommand, "npm run build && php artisan storage:link")
				eq(t, p.OutputDir, "")
			}},
		{name: "laravel without package.json", fs: files("composer.json", "{}", "artisan", ""), target: TargetApp,
			check: func(t *testing.T, p Plan) { eq(t, p.BuildCommand, "php artisan storage:link") }},
		{name: "laravel on site", fs: files("composer.json", "{}", "artisan", ""), target: TargetSite, errHas: "needs a server (laravel)"},
		{name: "nvmrc", fs: files("package.json", vite, ".nvmrc", "lts/iron\n"), target: TargetSite,
			check: func(t *testing.T, p Plan) { eq(t, p.NodeSpec, "lts/iron"); eq(t, p.NodeSource, ".nvmrc") }},
		{name: "engines", fs: files("package.json", `{"engines":{"node":">=20 <23"},"devDependencies":{"vite":"6"}}`), target: TargetSite,
			check: func(t *testing.T, p Plan) { eq(t, p.NodeSpec, ">=20 <23"); eq(t, p.NodeSource, "engines") }},
		{name: "no build override", fs: files("package.json", vite), target: TargetSite, o: Overrides{BuildCommand: str("")},
			check: func(t *testing.T, p Plan) {
				eq(t, p.BuildCommand, "")
				if !strings.Contains(strings.Join(p.Notes, "|"), "build command set by you") {
					t.Errorf("no note: %v", p.Notes)
				}
			}},
		{name: "output dir escape", fs: files("package.json", vite), target: TargetSite, o: Overrides{OutputDir: str("../x")}, errHas: "output_dir"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Detect(tc.fs, tc.target, tc.o)
			if tc.errHas != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errHas) {
					t.Fatalf("err = %v, want %q", err, tc.errHas)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tc.check != nil {
				tc.check(t, p)
			}
		})
	}
}

func eq[T comparable](t *testing.T, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestNodeRange(t *testing.T) {
	list := []NodeRelease{{"26.15.0", "Example"}, {"25.2.0", ""}, {"24.11.1", "Krypton"}, {"22.21.0", "Jod"}, {"20.19.5", "Iron"}}
	for spec, want := range map[string]string{
		"22": "22.21.0", "^24": "24.11.1", ">=20 <23": "22.21.0", "20.x || 24.x": "24.11.1", "~22.21": "22.21.0",
		"20.1 - 22": "22.21.0", "lts/*": "26.15.0", "lts/iron": "20.19.5", "node": "26.15.0", "v24.11.1": "24.11.1",
	} {
		r, ok, err := MatchNode(spec, list)
		if err != nil || !ok || r.Version != want {
			t.Errorf("%q: got %v ok=%v err=%v, want %s", spec, r, ok, err, want)
		}
	}
	if _, ok, err := MatchNode("18", list); ok || err != nil {
		t.Errorf("18: ok=%v err=%v", ok, err)
	}
	if _, _, err := MatchNode(">=x", list); err == nil {
		t.Error(">=x: want error")
	}
}

func TestCommands(t *testing.T) {
	pnpm := Plan{PackageManager: "pnpm", PackageManagerVersion: "10", InstallCommand: installCommand("pnpm", true), BuildCommand: "pnpm run build"}
	st := Commands(pnpm, "/h")
	if len(st) != 2 || st[0].Stage != StageInstall || st[1].Stage != StageBuild {
		t.Fatalf("stages = %+v", st)
	}
	for _, want := range []string{`[ -x "$HOME/.npme/pm/pnpm@10/node_modules/.bin/pnpm" ] || npm install --prefix "$HOME/.npme/pm/pnpm@10"`, "pnpm install --frozen-lockfile", "--package-import-method=copy"} {
		if !strings.Contains(st[0].Command, want) {
			t.Errorf("install command lacks %q: %s", want, st[0].Command)
		}
	}
	bun := Commands(Plan{PackageManager: "bun", PackageManagerVersion: "1", InstallCommand: installCommand("bun", true)}, "/h")
	if len(bun) != 1 || !strings.Contains(bun[0].Command, "--backend=copyfile") {
		t.Errorf("bun = %+v", bun)
	}
	std := Commands(Plan{Framework: "next-standalone", RootDir: "apps/web", PackageManager: "npm", BuildCommand: "npm run build"}, "/h")
	if last := std[len(std)-1]; last.Stage != StagePackage || !strings.Contains(last.Command, "cp -R .next/static '.next/standalone/apps/web/.next'/") {
		t.Errorf("standalone = %+v", std)
	}
}
