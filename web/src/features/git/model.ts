// Pure helpers of the git pages (no DOM, no API calls).
import type { components } from "../../api/schema";

type GitSource = components["schemas"]["GitSourceBody"];
type UpdateBody = components["schemas"]["UpdateGitSourceBody"];
type Plan = components["schemas"]["Plan"];

export type OverrideField =
  | "root_dir"
  | "framework"
  | "package_manager"
  | "package_manager_version"
  | "node_version"
  | "install_command"
  | "build_command"
  | "output_dir"
  | "start_command";

export const overrideFields: OverrideField[] = [
  "root_dir",
  "framework",
  "package_manager",
  "package_manager_version",
  "node_version",
  "install_command",
  "build_command",
  "output_dir",
  "start_command",
];

/** Body "build" object: fields whose override toggle is off are null (detect); on with "" means none. */
export function overridesBody(on: Partial<Record<OverrideField, boolean>>, values: Partial<Record<OverrideField, string>>): Record<OverrideField, string | null> {
  const out = {} as Record<OverrideField, string | null>;
  for (const f of overrideFields) out[f] = on[f] ? (values[f] ?? "") : null;
  return out;
}

export type Provider = "github" | "gitlab" | "gitea" | "bitbucket" | "other";

/** Host name of a repository URL (https, ssh:// and user@host:path); "" when it cannot be read. */
export function hostOf(repoUrl: string): string {
  const u = repoUrl.trim();
  const scheme = /^[a-z][a-z0-9+.-]*:\/\/([^/]*)/i.exec(u);
  let host = "";
  if (scheme) host = scheme[1].replace(/^.*@/, "").replace(/:\d+$/, "");
  else {
    const scp = /^(?:[^@/\s]+@)?([^:/\s]+):/.exec(u);
    if (scp) host = scp[1];
  }
  return host.toLowerCase();
}

/** Provider from the repo URL host: "github" | "gitlab" | "gitea" | "bitbucket" | "other" (codeberg.org → "gitea"). */
export function providerOf(repoUrl: string): Provider {
  const h = hostOf(repoUrl);
  if (h === "github.com" || h.startsWith("github.")) return "github";
  if (h === "gitlab.com" || h.startsWith("gitlab.")) return "gitlab";
  if (h === "codeberg.org" || h === "gitea.com" || h.startsWith("gitea.") || h.startsWith("forgejo.")) return "gitea";
  if (h === "bitbucket.org") return "bitbucket";
  return "other";
}

export const providerName: Record<Provider, string> = { github: "GitHub", gitlab: "GitLab", gitea: "Gitea / Forgejo", bitbucket: "Bitbucket", other: "your git server" };

/** Where to paste the deploy key (read-only). */
export function deployKeySteps(p: Provider): string[] {
  switch (p) {
    case "github":
      return ["Open the repository on GitHub → Settings → Deploy keys → Add deploy key.", "Paste the key. Leave “Allow write access” off.", "Click Add key."];
    case "gitlab":
      return ["Open the project on GitLab → Settings → Repository → Deploy keys → Add new key.", "Paste the key. Leave “Grant write permissions to this key” off.", "Click Add key."];
    case "gitea":
      return ["Open the repository → Settings → Deploy Keys → Add Deploy Key.", "Paste the key. Leave “Enable write access” off.", "Click Add Key."];
    case "bitbucket":
      return ["Open the repository on Bitbucket → Repository settings → Access keys → Add key.", "Paste the key (access keys are read-only).", "Click Add SSH key."];
    default:
      return ["Add the key to the repository as a read-only deploy key in your git server."];
  }
}

/** Where to create an access token with the least permissions. */
export function tokenSteps(p: Provider): string[] {
  switch (p) {
    case "github":
      return [
        "GitHub → Settings → Developer settings → Fine-grained personal access tokens → Generate new token.",
        "Repository access: only this repository. Permissions: Contents → Read-only.",
        "User name: leave x-access-token.",
      ];
    case "gitlab":
      return ["On GitLab: project → Settings → Access tokens (or Repository → Deploy tokens) → scope read_repository.", "User name: for a deploy token its user name, otherwise x-access-token."];
    case "gitea":
      return ["Gitea / Forgejo → Settings → Applications → Generate New Token → permission read:repository.", "User name: your user name."];
    case "bitbucket":
      return ["Bitbucket → repository → Repository settings → Access tokens → Create Repository Access Token → scope Repositories: Read.", "User name: x-token-auth."];
    default:
      return ["Create an access token that can only read this repository.", "User name: the one your git server expects with the token (often x-access-token)."];
  }
}

/** Webhook setup steps per provider (Ruling 30 texts). */
export function webhookSteps(p: Provider): string[] {
  switch (p) {
    case "github":
      return [
        "Open the repository on GitHub → Settings → Webhooks → Add webhook.",
        "Payload URL: the URL above. Content type: application/json.",
        "Secret: the secret above.",
        "Which events: Just the push event. Click Add webhook.",
      ];
    case "gitlab":
      return [
        "Open the project on GitLab → Settings → Webhooks → Add new webhook.",
        "URL: the URL above. Secret token: the secret above.",
        "Or, safer (the body is signed): leave Secret token empty, click Generate signing token, copy the whsec_… token and paste it under “Use a secret from your git provider” on this page.",
        "Trigger: Push events. Click Add webhook.",
      ];
    case "gitea":
      return [
        "Open the repository → Settings → Webhooks → Add Webhook → Gitea (or Forgejo).",
        "Target URL: the URL above. HTTP method: POST. POST content type: application/json.",
        "Secret: the secret above.",
        "Trigger on: Push events. Click Add Webhook.",
      ];
    case "bitbucket":
      return [
        "Open the repository on Bitbucket → Repository settings → Webhooks → Add webhook.",
        "Title: npme. URL: the URL above. Secret: the secret above.",
        "Triggers: Repository → Push. Click Save.",
      ];
    default:
      return ["In your git server add a webhook for push events.", "URL: the URL above. Method POST, content type application/json.", "Secret: the secret above (GitHub-style HMAC signature)."];
  }
}

/** URL of a preview: base "*.preview.example.com" → "https://slug.preview.example.com/". */
export function previewUrl(slug: string, base: string): string {
  return `https://${base.replace(/^\*\./, `${slug}.`)}/`;
}

export type EnvRow = { name: string; value: string; secret: boolean; preview: boolean; stored: boolean };

/** Everything the settings form of a source edits (strings for inputs). */
export type SettingsValues = {
  branch: string;
  on: Partial<Record<OverrideField, boolean>>;
  vals: Partial<Record<OverrideField, string>>;
  autoDeploy: boolean;
  autoInstallRuntime: boolean;
  applyStartCommand: boolean;
  buildEnv: EnvRow[];
  pollSeconds: string;
  webhook: boolean;
  submodules: boolean;
  lfs: boolean;
  previewsEnabled: boolean;
  previewBranches: string;
  previewMax: string;
  previewTtl: string;
};

/** Form values of a stored source; plan (a detection) fills the shown values of fields that are not overridden. */
export function toValues(s: GitSource, plan?: Plan | null): SettingsValues {
  const on: SettingsValues["on"] = {};
  const vals: SettingsValues["vals"] = {};
  for (const f of overrideFields) {
    const stored = s.build[f];
    on[f] = stored !== null && stored !== undefined;
    vals[f] = stored ?? (plan ? planValue(plan, f) : "");
  }
  return {
    branch: s.branch,
    on,
    vals,
    autoDeploy: s.auto_deploy,
    autoInstallRuntime: s.auto_install_runtime,
    applyStartCommand: false,
    buildEnv: (s.build_env ?? []).map((e) => ({ name: e.name, value: e.secret ? "" : e.value, secret: e.secret, preview: !!e.preview, stored: e.secret })),
    pollSeconds: String(s.poll_interval_seconds),
    webhook: s.webhook.enabled,
    submodules: s.submodules,
    lfs: s.lfs,
    previewsEnabled: s.previews.enabled,
    previewBranches: (s.previews.branches ?? []).join("\n"),
    previewMax: String(s.previews.max),
    previewTtl: String(s.previews.ttl_days),
  };
}

/** The detected value of an override field. */
export function planValue(p: Plan, f: OverrideField): string {
  switch (f) {
    case "node_version":
      return p.node_version;
    default:
      return p[f];
  }
}

/** Branch globs from a textarea: one per line or comma, empty entries dropped. */
export function splitList(s: string): string[] {
  return s
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter((x) => x !== "");
}

/**
 * Body of update-git-source: the stored source with the form values applied. The token is omitted (kept). A secret
 * build variable without a new value is sent without value (the server keeps the stored one).
 */
export function updateBody(s: GitSource, v: SettingsValues, patch: Partial<UpdateBody> = {}): UpdateBody {
  const num = (x: string, fallback: number) => (x.trim() === "" || Number.isNaN(Number(x)) ? fallback : Number(x));
  const body: UpdateBody = {
    repo_url: s.repo_url,
    auth: { kind: s.auth.kind as "none" | "ssh_key" | "token", ...(s.auth.kind === "token" ? { token_username: s.auth.token_username } : {}) },
    branch: v.branch.trim() || "main",
    enabled: s.enabled,
    auto_deploy: v.autoDeploy,
    auto_install_runtime: v.autoInstallRuntime,
    poll_interval_seconds: num(v.pollSeconds, 120),
    webhook: v.webhook,
    submodules: v.submodules,
    lfs: v.lfs,
    build: overridesBody(v.on, v.vals),
    build_env:
      s.target_kind === "site"
        ? v.buildEnv.map((e) => ({
            name: e.name.trim(),
            secret: e.secret,
            preview: e.preview,
            ...(e.secret && e.stored && e.value === "" ? {} : { value: e.value }),
          }))
        : undefined,
    previews: {
      enabled: v.previewsEnabled,
      branches: splitList(v.previewBranches),
      max: num(v.previewMax, s.target_kind === "site" ? 10 : 2),
      ttl_days: num(v.previewTtl, 14),
    },
    ...(s.target_kind === "app" ? { apply_start_command: v.applyStartCommand } : {}),
  };
  return { ...body, ...patch };
}

/** The settings that the stale guard compares (stored values, not the changing status). */
export const settingsKey = (s: GitSource) => s.updated_at ?? "";
