package builds

import "path"

// StageCommand is one sandbox stage of a build: Command runs through /bin/sh in Dir (relative to src) with Env added.
type StageCommand struct {
	Stage   Stage
	Dir     string
	Command string
	Env     []string
}

// pmPackage is the npm package and the directory name of a package manager that npme installs itself.
func pmPackage(p Plan) (pkg, dir string) {
	switch p.PackageManager {
	case "pnpm", "yarn", "bun":
		return p.PackageManager + "@" + p.PackageManagerVersion, p.PackageManager + "@" + p.PackageManagerVersion
	case "yarn-berry":
		return "@yarnpkg/cli-dist@" + p.PackageManagerVersion, "yarn-berry@" + p.PackageManagerVersion
	}
	return "", ""
}

// pmSetup is the shell prefix that installs the package manager once and puts it on PATH.
func pmSetup(p Plan) string {
	pkg, dir := pmPackage(p)
	if pkg == "" {
		return ""
	}
	bin := p.PackageManager
	if bin == "yarn-berry" {
		bin = "yarn"
	}
	return `[ -x "$HOME/.npme/pm/` + dir + `/node_modules/.bin/` + bin + `" ] || npm install --prefix "$HOME/.npme/pm/` + dir + `"` +
		` --no-audit --no-fund --no-save --no-package-lock ` + pkg + `; ` +
		`export PATH="$HOME/.npme/pm/` + dir + `/node_modules/.bin:$PATH"; `
}

func pmEnv(p Plan, home string) []string {
	switch p.PackageManager {
	case "yarn-berry":
		return []string{"YARN_ENABLE_GLOBAL_CACHE=1", "YARN_GLOBAL_FOLDER=" + home + "/.yarn-berry"}
	case "bun":
		return []string{"BUN_INSTALL_CACHE_DIR=" + home + "/.bun-cache"}
	}
	return nil
}

// Commands turns a plan into the sandbox stages (Rulings 9 and 10): Composer install, package manager setup +
// install, build, and the Next.js standalone copy. home is the build's HOME.
func Commands(p Plan, home string) []StageCommand {
	var out []StageCommand
	if p.Composer {
		out = append(out, StageCommand{Stage: StageInstall, Dir: p.RootDir, Command: composerInstall, Env: []string{
			"COMPOSER_HOME=" + home + "/.composer", "COMPOSER_CACHE_DIR=" + home + "/.cache/composer", "COMPOSER_NO_INTERACTION=1"}})
	}
	if p.InstallCommand != "" && !(p.Composer && p.InstallCommand == composerInstall) {
		out = append(out, StageCommand{Stage: StageInstall, Dir: p.InstallDir, Command: pmSetup(p) + p.InstallCommand, Env: pmEnv(p, home)})
	}
	if p.BuildCommand != "" {
		out = append(out, StageCommand{Stage: StageBuild, Dir: p.RootDir, Command: pmSetup(p) + p.BuildCommand, Env: pmEnv(p, home)})
	}
	if p.Framework == "next-standalone" {
		base := ".next/standalone"
		if p.RootDir != "" {
			base = path.Join(base, p.RootDir)
		}
		out = append(out, StageCommand{Stage: StagePackage, Dir: p.RootDir, Command: "cp -R public " + shq(base) + "/ 2>/dev/null || true; mkdir -p " +
			shq(base+"/.next") + " && cp -R .next/static " + shq(base+"/.next") + "/"})
	}
	return out
}
