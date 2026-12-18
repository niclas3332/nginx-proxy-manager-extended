package lockfile

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func usages(inv Inventory) map[string]string {
	out := map[string]string{}
	for _, p := range inv.Packages {
		out[p.Name] = p.Usage
	}
	return out
}

func TestImportCheck(t *testing.T) {
	composerLock := `{"packages":[
 {"name":"monolog/monolog","version":"3.5.0","autoload":{"psr-4":{"Monolog\\":"src/Monolog"}}},
 {"name":"guzzlehttp/guzzle","version":"7.8.0","autoload":{"psr-4":{"GuzzleHttp\\":"src/"},"files":["src/functions_include.php"]}},
 {"name":"twig/twig","version":"1.44.0","autoload":{"psr-0":{"Twig_":"lib/"}}},
 {"name":"symfony/polyfill-php80","version":"1.28.0","autoload":{"files":["bootstrap.php"]}},
 {"name":"psr/log","version":"3.0.0","autoload":{"psr-4":[]}}
]}`
	fsys := fstest.MapFS{
		"web/src/main.tsx":      {Data: []byte("import React from 'react'\nimport {\n  a,\n} from \"@tanstack/react-query/devtools\"\nimport './x.css'\nimport x from '@/lib/x'\nimport fs from 'node:fs'\n")},
		"web/src/lazy.js":       {Data: []byte("const m = await import( 'chart.js/auto' ); const y = require(\"lodash\");\nexport * from 'zod'\n")},
		"web/src/App.vue":       {Data: []byte("<script setup>\nimport { ref } from 'vue'\n</script>")},
		"web/dist/bundle.js":    {Data: []byte("require('left-pad')")},
		"web/node_modules/a.js": {Data: []byte("require('is-odd')")},
		"web/.cache/b.js":       {Data: []byte("require('is-even')")},
		"web/README.md":         {Data: []byte("import x from 'not-code'")},
		"app/Log.php":           {Data: []byte("<?php\nnamespace App;\nuse Monolog\\Logger;\nuse GuzzleHttp\\{Client, Psr7\\Request as R};\n$t = new \\Twig_Environment();\n")},
		"composer.lock":         {Data: []byte(composerLock)},
	}
	imp := ScanImportsFS(fsys, ".", "web/dist")
	if !imp.Complete {
		t.Fatalf("incomplete: %s", imp.Reason)
	}
	wantJS := []string{"@tanstack/react-query", "chart.js", "lodash", "react", "vue", "zod"}
	if got := slices.Sorted(maps.Keys(imp.JS)); !reflect.DeepEqual(got, wantJS) {
		t.Fatalf("js imports %v, want %v", got, wantJS)
	}

	inv := Inventory{Packages: []Package{
		{Ecosystem: NPM, Name: "react"}, {Ecosystem: NPM, Name: "@tanstack/react-query"}, {Ecosystem: NPM, Name: "left-pad"},
		{Ecosystem: NPM, Name: "loose-envify"},
		{Ecosystem: Packagist, Name: "monolog/monolog"}, {Ecosystem: Packagist, Name: "guzzlehttp/guzzle"},
		{Ecosystem: Packagist, Name: "twig/twig"}, {Ecosystem: Packagist, Name: "symfony/polyfill-php80"},
		{Ecosystem: Packagist, Name: "psr/log"},
	}}
	MarkUsage(&inv, imp, []File{{Path: "composer.lock", Data: []byte(composerLock)}})
	want := map[string]string{
		"react": UsageImported, "@tanstack/react-query": UsageImported, "left-pad": UsageNotImported, "loose-envify": UsageNotImported,
		"monolog/monolog": UsageImported, "guzzlehttp/guzzle": UsageImported, "twig/twig": UsageImported,
		"symfony/polyfill-php80": "", "psr/log": "",
	}
	if got := usages(inv); !reflect.DeepEqual(got, want) {
		t.Fatalf("usage %v, want %v", got, want)
	}

	t.Run("no autoload: Packagist unknown", func(t *testing.T) {
		inv := Inventory{Packages: []Package{{Ecosystem: Packagist, Name: "monolog/monolog"}, {Ecosystem: NPM, Name: "react"}}}
		MarkUsage(&inv, imp, nil)
		if got := usages(inv); got["monolog/monolog"] != "" || got["react"] != UsageImported {
			t.Fatalf("usage %v", got)
		}
	})

	t.Run("limit hit: all unknown", func(t *testing.T) {
		big := fstest.MapFS{"src/big.js": {Data: []byte(strings.Repeat("x", MaxSourceFileBytes+1))}, "src/a.js": {Data: []byte("import 'react'")}}
		imp := ScanImportsFS(big, ".")
		if imp.Complete {
			t.Fatal("a file above 1 MiB must make the check incomplete")
		}
		inv := Inventory{Packages: []Package{{Ecosystem: NPM, Name: "react"}}}
		MarkUsage(&inv, imp, nil)
		if inv.Packages[0].Usage != "" {
			t.Fatalf("usage %q", inv.Packages[0].Usage)
		}
	})

	t.Run("version folder with vendor", func(t *testing.T) {
		dir := t.TempDir()
		write := func(p, s string) {
			p = filepath.Join(dir, p)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write("public/index.php", "<?php\n$l = new \\Monolog\\Logger('x');\n")
		write("vendor/composer/installed.json", `{"packages":[{"name":"monolog/monolog","autoload":{"psr-4":{"Monolog\\":"src/Monolog"}}},{"name":"psr/log","autoload":{"psr-4":{"Psr\\Log\\":"src"}}}]}`)
		write("vendor/monolog/monolog/src/Logger.php", "<?php use Psr\\Log\\LoggerInterface;")
		imp := ScanImportsDir(dir)
		if !imp.Complete {
			t.Fatalf("incomplete: %s", imp.Reason)
		}
		inv := Inventory{Packages: []Package{{Ecosystem: Packagist, Name: "monolog/monolog"}, {Ecosystem: Packagist, Name: "psr/log"}}}
		MarkUsage(&inv, imp, nil)
		if got := usages(inv); got["monolog/monolog"] != UsageImported || got["psr/log"] != UsageNotImported {
			t.Fatalf("usage %v", got)
		}
	})
}
