package lockfile

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// summary renders packages as "name@version" with a "!dev" suffix for dev packages.
func summary(pkgs []Package) []string {
	out := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		s := p.Name + "@" + p.Version
		if p.Dev {
			s += "!dev"
		}
		out = append(out, s)
	}
	return out
}

func expect(t *testing.T, kind string, pkgs []Package, want ...string) {
	t.Helper()
	got := summary(pkgs)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("%s: got %v, want %v", kind, got, want)
	}
	for _, p := range pkgs {
		if p.Ecosystem == "" {
			t.Errorf("%s: package %s has no ecosystem", kind, p.Name)
		}
	}
}

func TestNpm(t *testing.T) {
	want := []string{"lodash@4.17.15", "react@17.0.2", "react@18.2.0", "vite@5.0.0!dev"}
	for _, f := range []struct{ name, file string }{{"package-lock.json", "package-lock-v3.json"}, {"npm-shrinkwrap.json", "npm-shrinkwrap.json"}} {
		kind, pkgs, err := Parse(f.name, readFixture(t, f.file))
		if err != nil || kind != "npm" {
			t.Fatalf("%s: kind %q err %v", f.file, kind, err)
		}
		expect(t, f.file, pkgs, want...)
	}

	// v1: nested dependencies, alias, dev, file: version skipped
	kind, pkgs, err := Parse("package-lock.json", readFixture(t, "package-lock-v1.json"))
	if err != nil || kind != "npm" {
		t.Fatalf("v1: kind %q err %v", kind, err)
	}
	expect(t, "v1", pkgs, "a@1.0.0", "lodash@4.17.15", "react@17.0.2", "react@18.2.0", "vite@5.0.0!dev")

	// the hidden node_modules lockfile is npm too
	if kind, _, err := Parse("node_modules/.package-lock.json", readFixture(t, "package-lock-v3.json")); err != nil || kind != "npm" {
		t.Errorf("hidden lockfile: kind %q err %v", kind, err)
	}

	// A-I-1: in v2/v3 a git, file: or URL tarball dependency has its package.json version; the source is in resolved
	_, pkgs, err = Parse("package-lock.json", []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},
"node_modules/@acme/internal-auth":{"version":"2.1.0","resolved":"git+ssh://git@git.acme.example/acme/internal-auth.git#0123abc"},
"node_modules/acme-local":{"version":"1.0.0","resolved":"file:vendor/acme-local-1.0.0.tgz"},
"node_modules/acme-tar":{"version":"3.0.0","resolved":"https://files.acme.example/acme-tar-3.0.0.tgz"},
"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "v3 non-registry", pkgs, "lodash@4.17.21")

	t.Run("deep", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(`{"lockfileVersion":1,"dependencies":`)
		for i := 0; i < 100; i++ {
			b.WriteString(`{"p":{"version":"1.0.0","dependencies":`)
		}
		b.WriteString(`{}`)
		for i := 0; i < 100; i++ {
			b.WriteString(`}}`)
		}
		b.WriteString(`}`)
		if _, _, err := Parse("package-lock.json", []byte(b.String())); err == nil {
			t.Error("expected an error for 100 nested levels")
		}
	})

	t.Run("invalid", func(t *testing.T) {
		secret := "SECRET-CONTENT"
		_, _, err := Parse("package-lock.json", []byte(`{"packages": `+secret))
		if err == nil {
			t.Fatal("expected an error")
		}
		if strings.Contains(err.Error(), secret) || len(err.Error()) > 200 {
			t.Errorf("error leaks input or is too long: %q", err)
		}
	})
}

func TestComposer(t *testing.T) {
	kind, pkgs, err := Parse("composer.lock", readFixture(t, "composer.lock"))
	if err != nil || kind != "composer" {
		t.Fatalf("kind %q err %v", kind, err)
	}
	expect(t, "composer", pkgs, "monolog/monolog@2.9.1", "phpunit/phpunit@9.6.0!dev", "symfony/http-kernel@v4.4.0")
	for _, p := range pkgs {
		if p.Ecosystem != Packagist {
			t.Errorf("%s: ecosystem %q", p.Name, p.Ecosystem)
		}
	}
}

func TestBun(t *testing.T) {
	kind, pkgs, err := Parse("bun.lock", readFixture(t, "bun.lock"))
	if err != nil || kind != "bun" {
		t.Fatalf("kind %q err %v", kind, err)
	}
	expect(t, "bun", pkgs, "@scope/pkg@1.0.0", "lodash@4.17.21")

	kind, _, err = Parse("bun.lockb", []byte{0, 1, 2})
	if kind != "bun" || err == nil || !strings.Contains(err.Error(), "--save-text-lockfile") {
		t.Errorf("bun.lockb: kind %q err %v", kind, err)
	}
}

func TestCompareVersions(t *testing.T) {
	order := []string{"1.0.0-beta.2", "1.0.0-beta.10", "1.0.0-rc.1", "1.0.0"}
	for i := 0; i+1 < len(order); i++ {
		if CompareVersions(order[i], order[i+1]) >= 0 || CompareVersions(order[i+1], order[i]) <= 0 {
			t.Errorf("%s should be < %s", order[i], order[i+1])
		}
	}
	less := [][2]string{{"1.2.3", "1.10.0"}, {"1.0.0-RC1", "1.0.0"}, {"4.17.20", "4.17.21"}}
	for _, c := range less {
		if CompareVersions(c[0], c[1]) >= 0 {
			t.Errorf("%s should be < %s", c[0], c[1])
		}
	}
	equal := [][2]string{{"v4.4.0", "4.4.0"}, {"2.0", "2.0.0"}, {"1.0.0+build", "1.0.0"}}
	for _, c := range equal {
		if got := CompareVersions(c[0], c[1]); got != 0 {
			t.Errorf("%s vs %s = %d, want 0", c[0], c[1], got)
		}
	}
	if fmt.Sprint(CompareVersions("4.17.21", "4.17.20")) != "1" {
		t.Error("4.17.21 should be > 4.17.20")
	}
}

func TestPnpm(t *testing.T) {
	cases := []struct {
		file string
		want []string
	}{
		{"pnpm-lock-v5.yaml", []string{"@babel/core@7.24.0!dev", "react@18.2.0"}},
		{"pnpm-lock-v5-inline.yaml", []string{"loose-envify@1.4.0", "react@18.2.0", "react-dom@18.2.0", "typescript@5.3.3!dev"}},
		{"pnpm-lock-v6.yaml", []string{"react-dom@18.2.0"}},
		{"pnpm-lock-v9.yaml", []string{"esbuild@0.19.0!dev", "loose-envify@1.4.0", "react@18.2.0", "vite@5.0.0!dev"}},
	}
	for _, c := range cases {
		kind, pkgs, err := Parse("pnpm-lock.yaml", readFixture(t, c.file))
		if err != nil || kind != "pnpm" {
			t.Fatalf("%s: kind %q err %v", c.file, kind, err)
		}
		expect(t, c.file, pkgs, c.want...)
	}

	_, _, err := Parse("pnpm-lock.yaml", []byte("lockfileVersion: '7.0'\n"))
	if err == nil || !strings.Contains(err.Error(), "unsupported pnpm lockfile version 7.0") {
		t.Errorf("version 7.0: %v", err)
	}

	t.Run("private registry key", func(t *testing.T) {
		doc := "lockfileVersion: 5.4\npackages:\n  registry.corp.example/foo/1.2.3:\n    dev: false\n  /bar/2.0.0:\n    dev: false\n"
		_, pkgs, err := Parse("pnpm-lock.yaml", []byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		expect(t, "v5 private", pkgs, "bar@2.0.0")
	})

	t.Run("alias bomb", func(t *testing.T) {
		// aliases under snapshots.*.dependencies, where the parser reads values
		var b bytes.Buffer
		b.WriteString("lockfileVersion: '9.0'\nsnapshots:\n  base@1.0.0:\n    dependencies: &d\n")
		for i := 0; i < 5000; i++ {
			fmt.Fprintf(&b, "      p%d: 1.0.0\n", i)
		}
		for i := 0; i < 3000; i++ {
			fmt.Fprintf(&b, "  s%d@1.0.0:\n    dependencies: *d\n", i)
		}
		start := time.Now()
		_, _, err := Parse("pnpm-lock.yaml", b.Bytes())
		if err == nil {
			t.Error("expected an error")
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("took %v", d)
		}
	})
}

func TestLimits(t *testing.T) {
	// C-1: big YAML maps must parse in linear time (yaml.v3 map decoding is quadratic)
	build := func(n int) (pn, yb []byte) {
		var p, y bytes.Buffer
		p.WriteString("lockfileVersion: '6.0'\npackages:\n")
		y.WriteString("__metadata:\n  version: 8\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&p, "  /pkg%d@1.0.0:\n    dev: false\n", i)
			fmt.Fprintf(&y, "\"pkg%d@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"pkg%d@npm:1.0.0\"\n", i, i)
		}
		return p.Bytes(), y.Bytes()
	}
	// fastest of 3 runs: a shared CI runner with -race makes single wall-clock values unreliable
	parseTime := func(name string, data []byte) time.Duration {
		best := time.Duration(1<<63 - 1)
		for range 3 {
			start := time.Now()
			if _, _, err := Parse(name, data); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	pnSmall, ybSmall := build(5000)
	pnBig, ybBig := build(20000)
	for _, c := range []struct {
		name       string
		small, big []byte
	}{{"pnpm-lock.yaml", pnSmall, pnBig}, {"yarn.lock", ybSmall, ybBig}} {
		// 4x the entries: linear parsing takes about 4x the time, quadratic parsing 16x
		small, big := parseTime(c.name, c.small), parseTime(c.name, c.big)
		if big > 8*small {
			t.Errorf("%s: 4x the entries took %v instead of %v (not linear)", c.name, big, small)
		}
	}
	const n = 60000
	pn, yb := build(n)
	for _, c := range []struct {
		name string
		data []byte
	}{{"pnpm-lock.yaml", pn}, {"yarn.lock", yb}} {
		if _, _, err := Parse(c.name, c.data); err != ErrTooManyPackages {
			t.Errorf("%s: err %v, want the package cap error", c.name, err)
		}
	}

	// I-1: the cap applies while parsing, for every format
	var yc, bn bytes.Buffer
	bn.WriteString(`{"packages":{`)
	for i := 0; i <= MaxPackages; i++ {
		fmt.Fprintf(&yc, "pkg%d@^1.0.0:\n  version \"1.0.0\"\n", i)
		if i > 0 {
			bn.WriteString(",")
		}
		fmt.Fprintf(&bn, `"pkg%d":["pkg%d@1.0.0"]`, i, i)
	}
	bn.WriteString("}}")
	for _, c := range []struct {
		name string
		data []byte
	}{{"yarn.lock", yc.Bytes()}, {"bun.lock", bn.Bytes()}} {
		if _, _, err := Parse(c.name, c.data); err != ErrTooManyPackages {
			t.Errorf("%s: err %v, want the package cap error", c.name, err)
		}
	}
}

// A-C-1: flow-style YAML at the size cap is refused before yaml.v3 builds its node tree (gigabytes without the bound).
func TestYAMLNodeBomb(t *testing.T) {
	fill := func(prefix, unit, suffix string) []byte {
		var b bytes.Buffer
		b.WriteString(prefix)
		for b.Len()+len(unit)+len(suffix) <= MaxFileBytes {
			b.WriteString(unit)
		}
		b.WriteString(suffix)
		return b.Bytes()
	}
	for _, c := range []struct {
		name string
		data []byte
	}{
		{"pnpm-lock.yaml", fill("lockfileVersion: '9.0'\ndependencies: {", "a,", "a}\n")},
		{"yarn.lock", fill("__metadata:\n  version: 8\n", "x: [a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a]\n", "")},
	} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, _, err := Parse(c.name, c.data)
		runtime.ReadMemStats(&after)
		if err == nil || !strings.Contains(err.Error(), "too complex") {
			t.Errorf("%s: err %v, want the too complex refusal", c.name, err)
		}
		if n := after.TotalAlloc - before.TotalAlloc; n > 16<<20 {
			t.Errorf("%s: allocated %d MiB", c.name, n>>20)
		}
	}
}

func TestYarn(t *testing.T) {
	classic := readFixture(t, "yarn-classic.lock")
	want := []string{"@babel/core@7.1.0", "react@18.2.0", "string-width@4.2.3"}
	kind, pkgs, err := Parse("yarn.lock", classic)
	if err != nil || kind != "yarn" {
		t.Fatalf("classic: kind %q err %v", kind, err)
	}
	expect(t, "classic", pkgs, want...)

	crlf := bytes.ReplaceAll(classic, []byte("\n"), []byte("\r\n"))
	if _, pkgs, err = Parse("yarn.lock", crlf); err != nil {
		t.Fatal(err)
	}
	expect(t, "classic CRLF", pkgs, want...)

	kind, pkgs, err = Parse("yarn.lock", readFixture(t, "yarn-berry.lock"))
	if err != nil || kind != "yarn-berry" {
		t.Fatalf("berry: kind %q err %v", kind, err)
	}
	expect(t, "berry", pkgs, "lodash@4.17.21", "resolve@1.22.8")
}

// noOpenFS fails the test when a file named refused is opened.
type noOpenFS struct {
	fstest.MapFS
	t       *testing.T
	refused string
}

func (f noOpenFS) Open(name string) (fs.File, error) {
	if path.Base(name) == f.refused {
		f.t.Errorf("%s was opened", name)
	}
	return f.MapFS.Open(name)
}

// TestLockfileEdgeCases: P17a parser and finder fixes.
func TestLockfileEdgeCases(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T)
	}{
		{"pnpm v6 npm alias", func(t *testing.T) {
			doc := "lockfileVersion: '6.0'\npackages:\n  /alias-name/npm:real@1.0.0:\n    dev: false\n  /react@18.2.0:\n    dev: false\n"
			_, pkgs, err := Parse("pnpm-lock.yaml", []byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			expect(t, "pnpm alias", pkgs, "react@18.2.0", "real@1.0.0")
		}},
		{"bun.lock malformed entry", func(t *testing.T) {
			doc := `{"lockfileVersion": 1, "packages": {"bad": {"x": 1}, "lodash": ["lodash@4.17.21", "", {}, "sha512-x"],}}`
			_, pkgs, err := Parse("bun.lock", []byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			expect(t, "bun", pkgs, "lodash@4.17.21")
		}},
		{"yarn dist tag starting with git", func(t *testing.T) {
			doc := "foo@github-tag:\n  version \"1.2.3\"\n\nbar@git+https://example.test/bar.git:\n  version \"2.0.0\"\n"
			_, pkgs, err := Parse("yarn.lock", []byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			expect(t, "yarn", pkgs, "foo@1.2.3")
		}},
		{"bun.lockb refused without reading", func(t *testing.T) {
			fsys := noOpenFS{MapFS: fstest.MapFS{"bun.lockb": {Data: []byte{0, 1, 2}}}, t: t, refused: "bun.lockb"}
			files, infos, err := FindFS(fsys, "")
			if err != nil || len(files) != 0 || len(infos) != 1 || !strings.Contains(infos[0].Error, "--save-text-lockfile") {
				t.Fatalf("got %v %+v %v", files, infos, err)
			}
		}},
		{"refused root npm lockfile falls back", func(t *testing.T) {
			root := t.TempDir()
			write(t, filepath.Join(root, "node_modules/.package-lock.json"), "{}")
			f, err := os.Create(filepath.Join(root, "package-lock.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Truncate(MaxFileBytes + 1); err != nil {
				t.Fatal(err)
			}
			f.Close()
			files, infos, err := FindDir(root, true)
			if err != nil || len(files) != 1 || files[0].Path != "node_modules/.package-lock.json" || len(infos) != 1 {
				t.Fatalf("got %v %+v %v", paths(files), infos, err)
			}
		}},
		{"yaml comment cost", func(t *testing.T) {
			data := bytes.Repeat([]byte("# a comment line\n"), (1<<20)/17)
			lines := bytes.Count(data, []byte("\n"))
			if c := YAMLCost(data, 1<<30); c < 4*lines {
				t.Fatalf("cost %d for %d comment lines, want at least %d", c, lines, 4*lines)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, c.run)
	}
}

func devFixture(t *testing.T, dir, lock string, withManifest bool) File {
	t.Helper()
	f := File{Path: lock, Data: readFixture(t, dir+"/"+lock)}
	if withManifest {
		f.Manifest = readFixture(t, dir+"/package.json")
	}
	return f
}

func TestYarnClassicDev(t *testing.T) {
	kind, pkgs, note, err := ParseFile(devFixture(t, "dev-yarn-classic", "yarn.lock", true))
	if err != nil || kind != "yarn" || note != "" {
		t.Fatalf("%q %q %v", kind, note, err)
	}
	expect(t, "yarn classic", pkgs, "jest@29.0.0!dev", "lodash@4.17.21", "loose-envify@1.4.0", "pretty-format@29.0.1!dev", "react@18.2.0")

	_, pkgs, note, _ = ParseFile(devFixture(t, "dev-yarn-classic", "yarn.lock", false))
	if !strings.Contains(note, "package.json is missing") {
		t.Errorf("note %q", note)
	}
	for _, p := range pkgs {
		if p.Dev {
			t.Errorf("%s marked dev without manifest", p.Name)
		}
	}
}

func TestYarnBerryDev(t *testing.T) {
	kind, pkgs, note, err := ParseFile(devFixture(t, "dev-yarn-berry", "yarn.lock", true))
	if err != nil || kind != "yarn-berry" || note != "" {
		t.Fatalf("%q %q %v", kind, note, err)
	}
	expect(t, "yarn berry", pkgs, "jest@29.0.0!dev", "lodash@4.17.21", "loose-envify@1.4.0", "pretty-format@29.0.1!dev", "react@18.2.0")
}

func TestBunDev(t *testing.T) {
	kind, pkgs, note, err := ParseFile(devFixture(t, "dev-bun", "bun.lock", false))
	if err != nil || kind != "bun" || note != "" {
		t.Fatalf("%q %q %v", kind, note, err)
	}
	// jest/ansi-styles (5.2.0) is only reached from jest; the top-level ansi-styles (4.3.0) from react.
	expect(t, "bun", pkgs, "ansi-styles@4.3.0", "ansi-styles@5.2.0!dev", "jest@29.0.0!dev", "lodash@4.17.21", "loose-envify@1.4.0", "pretty-format@29.0.1!dev", "react@18.2.0")
}

// A deep nested key made the parent walk of the dev marking quadratic (minutes for a small file).
func TestBunDeepKey(t *testing.T) {
	var deps []string
	for i := range 50 {
		deps = append(deps, fmt.Sprintf(`"d%d": "1.0.0"`, i))
	}
	key := strings.Repeat("a/", 20000) + "a"
	lock := fmt.Sprintf(`{"lockfileVersion": 1,
  "workspaces": {"": {"name": "x", "dependencies": {"a": "1.0.0"}, "devDependencies": {"b": "1.0.0"}}},
  "packages": {
    "a": ["a@1.0.0", "", {}, ""],
    "b": ["b@1.0.0", "", {}, ""],
    %q: ["a@1.0.1", "", {"dependencies": {%s}}, ""]
  }}`, key, strings.Join(deps, ", "))
	start := time.Now()
	_, pkgs, note, err := ParseFile(File{Path: "bun.lock", Data: []byte(lock)})
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("parse took %s", took)
	}
	if err != nil || note != noteDevTooLarge || len(pkgs) != 3 {
		t.Fatalf("note %q err %v pkgs %v", note, err, summary(pkgs))
	}
	for _, p := range pkgs {
		if p.Dev {
			t.Errorf("%s marked dev", p.Name)
		}
	}
}

func TestYarnWorkspacesNoDev(t *testing.T) {
	_, pkgs, note, err := ParseFile(devFixture(t, "dev-yarn-workspaces", "yarn.lock", true))
	if err != nil || !strings.Contains(note, "yarn workspaces") {
		t.Fatalf("%q %v", note, err)
	}
	if len(pkgs) == 0 {
		t.Fatal("no packages")
	}
	for _, p := range pkgs {
		if p.Dev {
			t.Errorf("%s marked dev", p.Name)
		}
	}
}
