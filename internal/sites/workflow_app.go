package sites

import (
	"bytes"
	"fmt"
	"strings"
)

// AppWorkflowInput holds the allow-listed inputs of a generated app workflow; empty fields get their defaults.
type AppWorkflowInput struct {
	Branch, AppDir, DeployURL, AppID, AppName string
}

type appWfView struct {
	In             AppWorkflowInput
	Branch         string
	CheckoutAction string
	Secret         string
}

// GenerateAppWorkflow validates the inputs and renders the GitHub Actions workflow that uploads a folder of the
// repository to the deploy endpoint of an app and waits for the deploy. There is no Node.js setup: npme installs
// the dependencies and builds inside the app sandbox.
func GenerateAppWorkflow(in AppWorkflowInput) (Workflow, error) {
	if in.Branch == "" {
		in.Branch = "main"
	}
	if !branchRe.MatchString(in.Branch) || strings.Contains(in.Branch, "..") {
		return Workflow{}, wfInvalid("branch", "must be a branch name of letters, digits, . _ - and / (at most 100 characters)")
	}
	if in.AppDir == "" {
		in.AppDir = "."
	}
	if in.AppDir != "." {
		if !outputDirRe.MatchString(in.AppDir) {
			return Workflow{}, wfInvalid("app_dir", "must be . or a relative folder name of letters, digits, . _ - and /")
		}
		for _, seg := range strings.Split(in.AppDir, "/") {
			if seg == ".." || strings.HasPrefix(seg, "-") {
				return Workflow{}, wfInvalid("app_dir", "must not contain .. or a part that starts with -")
			}
		}
	}
	if !nameRe.MatchString(in.AppName) {
		return Workflow{}, wfInvalid("name", "is not a valid app name")
	}
	if !siteIDRe.MatchString(in.AppID) {
		return Workflow{}, wfInvalid("app_id", "is not a valid app ID")
	}
	if !deployURLRe.MatchString(in.DeployURL) {
		return Workflow{}, wfInvalid("host_id", "needs a host with a certificate and Deploy endpoint turned on")
	}

	v := appWfView{In: in, Branch: yamlScalar(in.Branch), CheckoutAction: actionCheckout, Secret: deployTokenSecret}
	var buf bytes.Buffer
	if err := appPushTmpl.Execute(&buf, v); err != nil {
		return Workflow{}, fmt.Errorf("render workflow: %w", err)
	}
	w := Workflow{Filename: ".github/workflows/npme-deploy-" + in.AppName + ".yml", YAML: buf.String()}
	folder := "the repository"
	if in.AppDir != "." {
		folder = "the folder " + in.AppDir
	}
	w.Secrets = []WorkflowSecret{{Name: deployTokenSecret, Description: "The deploy token of this app. Add it under Settings > Secrets and variables > Actions."}}
	w.Steps = []string{
		"Save this file as " + w.Filename + " in your repository.",
		"On every push to " + in.Branch + " (or when you start it by hand) GitHub Actions checks out the code and packs " +
			folder + " without .git and node_modules.",
		"Add the secret " + deployTokenSecret + " to the repository (create the token with the preset Deploy one app).",
		"The archive is sent to " + in.DeployURL + ". npme installs the dependencies, builds and starts the new version " +
			"in the app sandbox; the job waits for the deploy and fails when the deploy fails.",
	}
	return w, nil
}

// The archive goes to $RUNNER_TEMP: with app_dir "." it would else be written into the folder that is packed.
var appPushTmpl = wfTemplate("app-push", `name: Deploy <% .In.AppName %> to npme

on:
  push:
    branches: [<% .Branch %>]
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: npme-deploy-<% .In.AppID %>
  cancel-in-progress: false

jobs:
  deploy:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: <% .CheckoutAction %>
        with:
          persist-credentials: false
      - name: Pack <% .In.AppDir %>
        run: |
          tar --exclude=.git --exclude=node_modules -czf "$RUNNER_TEMP/app.tar.gz" -C <% .In.AppDir %> .
      - name: Upload to npme and wait for the deploy
        env:
          NPME_DEPLOY_TOKEN: ${{ secrets.<% .Secret %> }}
        run: |
          curl --fail-with-body --silent --show-error --max-time 660 \
            -H "Authorization: Bearer ${NPME_DEPLOY_TOKEN}" \
            -H "Content-Type: application/octet-stream" \
            --data-binary "@$RUNNER_TEMP/app.tar.gz" \
            "<% .In.DeployURL %>?app=<% .In.AppID %>&label=${GITHUB_SHA::12}&wait=true"
`)
