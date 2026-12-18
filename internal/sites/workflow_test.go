package sites

import (
	"errors"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

func TestWorkflow(t *testing.T) {
	base := WorkflowInput{Variant: "push", DeployURL: "https://www.example.test/api/deploy", SiteID: "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", SiteName: "shop"}
	gen := func(mod func(*WorkflowInput)) (Workflow, error) {
		in := base
		if mod != nil {
			mod(&in)
		}
		return GenerateWorkflow(in)
	}
	has := func(t *testing.T, w Workflow, want ...string) {
		t.Helper()
		for _, s := range want {
			if !strings.Contains(w.YAML, s) {
				t.Errorf("YAML lacks %q:\n%s", s, w.YAML)
			}
		}
	}
	hasNot := func(t *testing.T, w Workflow, bad ...string) {
		t.Helper()
		for _, s := range bad {
			if strings.Contains(w.YAML, s) {
				t.Errorf("YAML contains %q:\n%s", s, w.YAML)
			}
		}
	}

	t.Run("push npm defaults", func(t *testing.T) {
		w, err := gen(nil)
		if err != nil {
			t.Fatal(err)
		}
		has(t, w, "on:", "branches: [main]", "workflow_dispatch:", "permissions:", "contents: read",
			"actions/checkout@v7", "persist-credentials: false", "actions/setup-node@v7", `node-version: "24"`,
			"cache: npm", "npm ci", "npm run build", "tar --exclude=.git -czf site.tar.gz -C dist .",
			"Authorization: Bearer ${NPME_DEPLOY_TOKEN}", "https://www.example.test/api/deploy?site="+base.SiteID,
			"secrets.NPME_DEPLOY_TOKEN")
		has(t, w, `mkdir -p "dist/.npme"`, "for f in package-lock.json", " composer.lock package.json; do")
		if strings.Index(w.YAML, "for f in package-lock.json") > strings.Index(w.YAML, "tar --exclude") {
			t.Error("the lockfiles must be copied before the archive step")
		}
		if w.Filename != ".github/workflows/npme-deploy-shop.yml" {
			t.Errorf("filename %q", w.Filename)
		}
		if len(w.Secrets) != 1 || w.Secrets[0].Name != "NPME_DEPLOY_TOKEN" || len(w.Steps) == 0 {
			t.Errorf("secrets/steps: %+v %v", w.Secrets, w.Steps)
		}
	})
	t.Run("pnpm", func(t *testing.T) {
		w, err := gen(func(in *WorkflowInput) { in.PackageManager = "pnpm" })
		if err != nil {
			t.Fatal(err)
		}
		has(t, w, "pnpm/action-setup@v6", "pnpm install --frozen-lockfile", "pnpm run build", "cache: pnpm")
		if strings.Index(w.YAML, "pnpm/action-setup@v6") > strings.Index(w.YAML, "actions/setup-node@v7") {
			t.Error("pnpm setup must come before setup-node")
		}
	})
	t.Run("none", func(t *testing.T) {
		w, err := gen(func(in *WorkflowInput) { in.PackageManager = "none" })
		if err != nil {
			t.Fatal(err)
		}
		hasNot(t, w, "setup-node")
	})
	t.Run("pull", func(t *testing.T) {
		w, err := gen(func(in *WorkflowInput) { in.Variant = "pull"; in.DeployURL = "" })
		if err != nil {
			t.Fatal(err)
		}
		has(t, w, "contents: write", "zip -qr", "gh release create", "GH_TOKEN: ${{ github.token }}", "site.zip")
		has(t, w, `mkdir -p "dist/.npme"`, "for f in package-lock.json")
		if strings.Index(w.YAML, "for f in package-lock.json") > strings.Index(w.YAML, "zip -qr") {
			t.Error("the lockfiles must be copied before the zip step")
		}
		hasNot(t, w, "secrets.")
		if len(w.Secrets) != 0 {
			t.Errorf("secrets %+v", w.Secrets)
		}
	})
	t.Run("rejects", func(t *testing.T) {
		cases := map[string]func(*WorkflowInput){
			"branch":             func(in *WorkflowInput) { in.Branch = "a..b" },
			"branch ":            func(in *WorkflowInput) { in.Branch = "a b" },
			"output_dir":         func(in *WorkflowInput) { in.OutputDir = "../x" },
			"output_dir/":        func(in *WorkflowInput) { in.OutputDir = "/abs" },
			"build_command":      func(in *WorkflowInput) { in.BuildCommand = "a\nb" },
			"node_version":       func(in *WorkflowInput) { in.NodeVersion = "latest" },
			"variant":            func(in *WorkflowInput) { in.Variant = "ftp" },
			"host_id":            func(in *WorkflowInput) { in.DeployURL = "" },
			"host_id url":        func(in *WorkflowInput) { in.DeployURL = `https://x.example.test/api/deploy" ; id #` },
			"asset_name":         func(in *WorkflowInput) { in.Variant = "pull"; in.AssetName = "a b.zip" },
			"build_command ${{":  func(in *WorkflowInput) { in.BuildCommand = "echo ${{ secrets.X }}" },
			"asset_name -":       func(in *WorkflowInput) { in.Variant = "pull"; in.AssetName = "-x.zip" },
			"build_command 2028": func(in *WorkflowInput) { in.BuildCommand = "a\u2028b" },
			"build_command 2029": func(in *WorkflowInput) { in.BuildCommand = "a\u2029b" },
			"output_dir .":       func(in *WorkflowInput) { in.OutputDir = "." },
			"output_dir ./":      func(in *WorkflowInput) { in.OutputDir = "./" },
			"output_dir ./.":     func(in *WorkflowInput) { in.OutputDir = "./." },
		}
		for name, mod := range cases {
			_, err := gen(mod)
			var ve *hosts.ValidationError
			if !errors.As(err, &ve) {
				t.Errorf("%s: want ValidationError, got %v", name, err)
				continue
			}
			if want := strings.Fields(name)[0]; strings.TrimRight(want, "/") != ve.Field {
				t.Errorf("%s: field %q", name, ve.Field)
			}
		}
	})
	t.Run("build command stays in the block", func(t *testing.T) {
		w, err := gen(func(in *WorkflowInput) { in.BuildCommand = "npm run build # x: y" })
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(w.YAML, "\n")
		found := false
		for i, l := range lines {
			if strings.Contains(l, "x: y") {
				found = true
				if l != "          npm run build # x: y" {
					t.Errorf("line %q", l)
				}
				if !strings.HasPrefix(lines[i+1], "      - ") {
					t.Errorf("next line %q", lines[i+1])
				}
				if !strings.HasSuffix(lines[i-1], "run: |") {
					t.Errorf("previous line %q", lines[i-1])
				}
			}
		}
		if !found || strings.Count(w.YAML, "x: y") != 1 {
			t.Error("build command not found exactly once")
		}
	})
}

func TestGenerateAppWorkflow(t *testing.T) {
	base := AppWorkflowInput{DeployURL: "https://www.example.test/api/deploy", AppID: "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", AppName: "api"}
	w, err := GenerateAppWorkflow(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"branches: [main]", "persist-credentials: false", "--exclude=node_modules", "-C . .",
		"--max-time 660", "timeout-minutes: 20", "group: npme-deploy-" + base.AppID, "secrets.NPME_DEPLOY_TOKEN",
		"https://www.example.test/api/deploy?app=" + base.AppID + "&label=${GITHUB_SHA::12}&wait=true"} {
		if !strings.Contains(w.YAML, s) {
			t.Errorf("YAML lacks %q:\n%s", s, w.YAML)
		}
	}
	if strings.Contains(w.YAML, "setup-node") || w.Filename != ".github/workflows/npme-deploy-api.yml" {
		t.Errorf("filename %q or Node setup in:\n%s", w.Filename, w.YAML)
	}
	in := base
	in.Branch = "on"
	if w, err = GenerateAppWorkflow(in); err != nil || !strings.Contains(w.YAML, `branches: ["on"]`) {
		t.Errorf("branch on: %v\n%s", err, w.YAML)
	}
	for field, mod := range map[string]func(*AppWorkflowInput){
		"app_dir": func(in *AppWorkflowInput) { in.AppDir = "../x" },
		"host_id": func(in *AppWorkflowInput) { in.DeployURL = "http://www.example.test/api/deploy" },
	} {
		in := base
		mod(&in)
		_, err := GenerateAppWorkflow(in)
		var ve *hosts.ValidationError
		if !errors.As(err, &ve) || ve.Field != field {
			t.Errorf("%s: got %v", field, err)
		}
	}
}
