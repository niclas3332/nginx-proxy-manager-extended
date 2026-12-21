// Pure rules of the captcha secret in the CrowdSec form (CrowdSecCard): which instances have a secret, which one the
// form offers or preselects as the source of a copy (copy-captcha-secret, run on the servers; the secret never comes
// to the browser) and what a save writes to one instance.

export type Provider = "none" | "turnstile" | "hcaptcha";

/** The captcha state of one instance. id = "local" for this instance. */
export type CaptchaRow = { id: string; name: string; provider: Provider; siteId: string; secretSet: boolean };

/** Value of the form field captcha_secret_from: no choice yet (the form may preselect), no copy, or a source ID. */
export const noCopy = "-";

/** "a, b and c" */
function list(names: string[]): string {
  if (names.length <= 1) return names.join("");
  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/**
 * The state line under the secret: "set on all 3 instances", "not set", "set on npme; not set on Hetzner,
 * JohnnyAndFred and npme (2)". One instance: "set" / "not set".
 */
export function secretStateText(rows: { name: string; secretSet: boolean }[]): string {
  const set = rows.filter((r) => r.secretSet).map((r) => r.name);
  const unset = rows.filter((r) => !r.secretSet).map((r) => r.name);
  if (rows.length <= 1) return set.length === 1 ? "set" : "not set";
  if (unset.length === 0) return `set on all ${rows.length} instances`;
  if (set.length === 0) return `not set on any of the ${rows.length} instances`;
  return `set on ${list(set)}; not set on ${list(unset)}`;
}

/** Instances whose captcha setup can be copied: a provider, a site key and a stored secret. */
export function secretSources(all: CaptchaRow[]): CaptchaRow[] {
  return all.filter((r) => r.secretSet && r.provider !== "none" && r.siteId.trim() !== "");
}

/**
 * The instances of the form that get the secret of from on save: every target without a stored secret except the
 * source. explicit = the user chose the source ("Use the secret of …"); otherwise (preselected) only targets that get
 * a provider. A typed secret wins over every copy.
 */
export function copyTargets(
  targets: { id: string; secretSet: boolean; provider: Provider }[],
  from: string,
  explicit: boolean,
  typed: boolean,
): string[] {
  if (!from || from === noCopy || typed) return [];
  return targets.filter((t) => t.id !== from && !t.secretSet && (explicit || t.provider !== "none")).map((t) => t.id);
}

/**
 * The source the form preselects: when a target gets a provider but has neither a stored nor a typed secret, the first
 * other instance with a complete setup (one with the same provider first). "" when nothing needs it or no source
 * exists.
 */
export function autoSource(targets: { id: string; secretSet: boolean; provider: Provider }[], sources: CaptchaRow[], typed: boolean): string {
  if (typed) return "";
  const needs = targets.filter((t) => !t.secretSet && t.provider !== "none");
  if (needs.length === 0) return "";
  const ids = new Set(needs.map((t) => t.id));
  const candidates = sources.filter((s) => !ids.has(s.id));
  const want = needs[0].provider;
  return (candidates.find((s) => s.provider === want) ?? candidates[0])?.id ?? "";
}

/**
 * Provider and site key of the settings PUT after a copy: a value the user changed for this instance (next differs
 * from current) wins, else the copied one, so the PUT does not turn the copied provider off again.
 */
export function afterCopy(
  next: { provider: Provider; siteId: string },
  current: { provider: Provider; siteId: string },
  copied: { provider: string; site_id: string },
): { provider: Provider; siteId: string } {
  return {
    provider: next.provider !== current.provider ? next.provider : (copied.provider as Provider),
    siteId: next.siteId !== current.siteId ? next.siteId : copied.site_id,
  };
}
