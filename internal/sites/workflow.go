package sites

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"strings"
	"text/template"
	"unicode"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// Third-party actions used by the generated workflows (pinned to a major version, in one place).
const (
	actionCheckout  = "actions/checkout@v7"
	actionSetupNode = "actions/setup-node@v7"
	actionPnpm      = "pnpm/action-setup@v6"
)

const deployTokenSecret = "NPME_DEPLOY_TOKEN"

// WorkflowInput holds the allow-listed inputs of a generated workflow; empty fields get their defaults.
type WorkflowInput struct {
	Variant, Branch, PackageManager, NodeVersion, BuildCommand, OutputDir, AssetName string
	DeployURL, SiteID, SiteName                                                      string
}

type WorkflowSecret struct{ Name, Description string }

type Workflow struct {
	Filename, YAML string
	Secrets        []WorkflowSecret
	Steps          []string
}

var (
	branchRe     = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,100}$`)
	nodeVersion  = regexp.MustCompile(`^(?:[0-9]{2}|lts/\*)$`)
	outputDirRe  = regexp.MustCompile(`^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`)
	assetNameRe  = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]{0,99}\.zip$`) // no leading - (gh would read a flag)
	deployURLRe  = regexp.MustCompile(`^https://[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::[0-9]{1,5})?/api/deploy$`)
	siteIDRe     = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	yamlReserved = regexp.MustCompile(`(?i)^(?:true|false|null|yes|no|on|off|y|n|~|[-+]?[0-9.][0-9._]*(?:e[-+]?[0-9]+)?)$`)
)

// isControlOrLineSep matches control characters and U+2028/U+2029, which a YAML parser may read as a line break.
func isControlOrLineSep(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp)
}

func wfInvalid(field, reason string) error {
	return &hosts.ValidationError{Field: field, Reason: reason}
}

// yamlScalar writes s as a plain scalar when that is unambiguous, else as a double-quoted one. s only holds
// the characters of branchRe, so no escaping beyond the quotes is needed.
func yamlScalar(s string) string {
	if yamlReserved.MatchString(s) || strings.HasPrefix(s, "-") || strings.HasPrefix(s, ".") {
		return `"` + s + `"`
	}
	return s
}

type wfView struct {
	In                             WorkflowInput
	Branch                         string
	Pnpm, Node                     bool
	Cache, Install, Build, Archive string
	CheckoutAction, NodeAction     string
	PnpmAction                     string
	Secret                         string
}

// GenerateWorkflow validates the inputs (Ruling 16), applies defaults and renders the GitHub Actions workflow.
// Every value is checked against a strict pattern before it reaches the template; the build command is only
// ever written as a line of a `run: |` block scalar.
func GenerateWorkflow(in WorkflowInput) (Workflow, error) {
	if in.Variant != "push" && in.Variant != "pull" {
		return Workflow{}, wfInvalid("variant", "must be push or pull")
	}
	if in.Branch == "" {
		in.Branch = "main"
	}
	if !branchRe.MatchString(in.Branch) || strings.Contains(in.Branch, "..") {
		return Workflow{}, wfInvalid("branch", "must be a branch name of letters, digits, . _ - and / (at most 100 characters)")
	}
	switch in.PackageManager {
	case "":
		in.PackageManager = "npm"
	case "npm", "pnpm", "none":
	default:
		return Workflow{}, wfInvalid("package_manager", "must be npm, pnpm or none")
	}
	if in.NodeVersion == "" {
		in.NodeVersion = "24"
	}
	if !nodeVersion.MatchString(in.NodeVersion) {
		return Workflow{}, wfInvalid("node_version", "must be a major version such as 24, or lts/*")
	}
	if in.OutputDir == "" {
		in.OutputDir = "dist"
	}
	if !outputDirRe.MatchString(in.OutputDir) {
		return Workflow{}, wfInvalid("output_dir", "must be a relative folder name of letters, digits, . _ - and /")
	}
	for _, seg := range strings.Split(in.OutputDir, "/") {
		if seg == ".." || strings.HasPrefix(seg, "-") {
			return Workflow{}, wfInvalid("output_dir", "must not contain .. or a part that starts with -")
		}
	}
	if path.Clean(in.OutputDir) == "." { // the archive would be written into the folder that is packed
		return Workflow{}, wfInvalid("output_dir", "must be a folder inside the repository, not the repository itself")
	}
	in.BuildCommand = strings.TrimSpace(in.BuildCommand)
	if in.BuildCommand == "" {
		switch in.PackageManager {
		case "npm":
			in.BuildCommand = "npm run build"
		case "pnpm":
			in.BuildCommand = "pnpm run build"
		}
	}
	if !utf8.ValidString(in.BuildCommand) || utf8.RuneCountInString(in.BuildCommand) > 200 ||
		strings.ContainsFunc(in.BuildCommand, isControlOrLineSep) || strings.Contains(in.BuildCommand, "${{") {
		return Workflow{}, wfInvalid("build_command", "must be one line of at most 200 characters without control characters, line separators or ${{")
	}
	if err := ValidateName(in.SiteName); err != nil {
		return Workflow{}, err
	}
	if !siteIDRe.MatchString(in.SiteID) {
		return Workflow{}, wfInvalid("site_id", "is not a valid site ID")
	}
	if in.Variant == "push" && !deployURLRe.MatchString(in.DeployURL) {
		return Workflow{}, wfInvalid("host_id", "needs a host with a certificate and Deploy endpoint turned on")
	}
	if in.AssetName == "" {
		in.AssetName = "site.zip"
	}
	if in.Variant == "pull" && !assetNameRe.MatchString(in.AssetName) {
		return Workflow{}, wfInvalid("asset_name", "must be a file name of letters, digits, . _ - ending in .zip, not starting with -")
	}

	v := wfView{In: in, Branch: yamlScalar(in.Branch), Pnpm: in.PackageManager == "pnpm", Node: in.PackageManager != "none",
		Build: in.BuildCommand, CheckoutAction: actionCheckout, NodeAction: actionSetupNode, PnpmAction: actionPnpm, Secret: deployTokenSecret}
	switch in.PackageManager {
	case "npm":
		v.Cache, v.Install = "npm", "npm ci"
	case "pnpm":
		v.Cache, v.Install = "pnpm", "pnpm install --frozen-lockfile"
	}
	tmpl := pushTmpl
	if in.Variant == "pull" {
		tmpl = pullTmpl
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, v); err != nil {
		return Workflow{}, fmt.Errorf("render workflow: %w", err)
	}
	w := Workflow{Filename: ".github/workflows/npme-deploy-" + in.SiteName + ".yml", YAML: buf.String()}
	build := ""
	if in.PackageManager != "none" {
		build = "Installs Node.js " + in.NodeVersion + " and the dependencies, then "
	}
	if in.BuildCommand != "" {
		build += "runs your build command."
	} else {
		build += "uses the files in the repository as they are."
	}
	w.Steps = []string{
		"Save this file as " + w.Filename + " in your repository.",
		"On every push to " + in.Branch + " (or when you start it by hand) GitHub Actions checks out the code. " + build,
	}
	if in.Variant == "push" {
		w.Secrets = []WorkflowSecret{{Name: deployTokenSecret, Description: "The deploy token of this site. Add it under Settings > Secrets and variables > Actions."}}
		w.Steps = append(w.Steps,
			"Add the secret "+deployTokenSecret+" to the repository (create the token on the Deploy tab).",
			"The folder "+in.OutputDir+" is packed and sent to "+in.DeployURL+".")
	} else {
		w.Steps = append(w.Steps,
			"The folder "+in.OutputDir+" is zipped and published as a GitHub release with the file "+in.AssetName+".",
			"Turn on the GitHub release source for this site; npme finds the new release and deploys it. No secret is needed.")
	}
	return w, nil
}

// Delimiters <% %> avoid a clash with GitHub's ${{ }} expressions.
func wfTemplate(name, body string) *template.Template {
	return template.Must(template.New(name).Delims("<%", "%>").Parse(body))
}

const wfHead = `name: Deploy <% .In.SiteName %> to npme

on:
  push:
    branches: [<% .Branch %>]
  workflow_dispatch:

permissions:
  contents: <% .Permission %>
`

var pushTmpl = wfTemplate("push", strings.ReplaceAll(wfHead, "<% .Permission %>", "read")+`
concurrency:
  group: npme-deploy-<% .In.SiteID %>
  cancel-in-progress: false

jobs:
  deploy:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: <% .CheckoutAction %>
        with:
          persist-credentials: false
`+wfBuildSteps+wfKeepLockfiles+`      - name: Pack <% .In.OutputDir %>
        run: |
          tar --exclude=.git -czf site.tar.gz -C <% .In.OutputDir %> .
      - name: Upload to npme
        env:
          NPME_DEPLOY_TOKEN: ${{ secrets.<% .Secret %> }}
        run: |
          curl --fail-with-body --silent --show-error --max-time 900 \
            -H "Authorization: Bearer ${NPME_DEPLOY_TOKEN}" \
            -H "Content-Type: application/octet-stream" \
            --data-binary @site.tar.gz \
            "<% .In.DeployURL %>?site=<% .In.SiteID %>&label=${GITHUB_SHA::12}"
`)

var pullTmpl = wfTemplate("pull", strings.ReplaceAll(wfHead, "<% .Permission %>", "write")+`
concurrency:
  group: npme-deploy-<% .In.SiteID %>
  cancel-in-progress: false

jobs:
  release:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: <% .CheckoutAction %>
        with:
          persist-credentials: false
`+wfBuildSteps+wfKeepLockfiles+`      - name: Zip <% .In.OutputDir %>
        run: |
          (cd <% .In.OutputDir %> && zip -qr "$GITHUB_WORKSPACE/<% .In.AssetName %>" . -x '.git/*')
      - name: Publish a GitHub release
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh release create "site-${GITHUB_RUN_NUMBER}-${GITHUB_RUN_ATTEMPT}" "<% .In.AssetName %>" --target "$GITHUB_SHA" --title "Site build ${GITHUB_RUN_NUMBER}" --notes "Commit ${GITHUB_SHA}"
`)

const wfKeepLockfiles = `      - name: Keep the lockfiles and package.json for the npme security scan (served as 404)
        run: |
          mkdir -p "<% .In.OutputDir %>/.npme"
          for f in package-lock.json npm-shrinkwrap.json pnpm-lock.yaml yarn.lock bun.lock composer.lock package.json; do
            if [ -f "$f" ]; then cp "$f" "<% .In.OutputDir %>/.npme/"; fi
          done
`

// wfBuildSteps: optional pnpm and Node setup, dependency install and the build command.
const wfBuildSteps = `<% if .Pnpm %>      - uses: <% .PnpmAction %>
<% end %><% if .Node %>      - uses: <% .NodeAction %>
        with:
          node-version: "<% .In.NodeVersion %>"
          cache: <% .Cache %>
      - name: Install dependencies
        run: |
          <% .Install %>
<% end %><% if .Build %>      - name: Build
        run: |
          <% .Build %>
<% end %>`
