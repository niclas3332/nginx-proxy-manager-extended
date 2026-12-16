export type WizardStep = "two-factor" | "domain" | "certificate" | "admin-host" | "switch" | "admin-port" | "done";

export type StepInput = {
  status: "in_progress" | "completed" | "skipped";
  /** TOTP is on for the logged-in user. */
  totpEnabled: boolean;
  /** The user skipped the two-factor step in this visit (local UI state, not stored). */
  totpSkipped: boolean;
  /** Admin domain; empty before the domain step. */
  domain: string;
  /** The user pressed Continue on the domain step; a stored domain counts as confirmed after a reload. */
  domainConfirmed: boolean;
  certificate: { status: string } | null;
  adminHost: { enabled: boolean } | null;
  httpsOk: boolean;
  /** The page runs on the admin domain (through the admin host), not on port 8081. */
  viaAdminHost: boolean;
};

/**
 * The step the wizard shows, derived from the server state plus two local flags, so a reload or a second browser
 * resumes at the right step.
 */
export function currentStep(s: StepInput): WizardStep {
  if (s.status !== "in_progress") return "done";
  if (!s.totpEnabled && !s.totpSkipped) return "two-factor";
  if (!s.domain || !s.domainConfirmed) return "domain";
  if (!s.certificate) return "certificate";
  if (!s.adminHost || !s.adminHost.enabled || s.certificate.status !== "valid") return "admin-host";
  if (!s.viaAdminHost) return "switch";
  return "admin-port";
}

/** The six items of the step list; two-factor belongs to "Account". */
export const stepItems: { label: string; steps: WizardStep[] }[] = [
  { label: "Account", steps: ["two-factor"] },
  { label: "Domain", steps: ["domain"] },
  { label: "Certificate", steps: ["certificate"] },
  { label: "Admin host", steps: ["admin-host"] },
  { label: "Switch to HTTPS", steps: ["switch"] },
  { label: "Admin port", steps: ["admin-port"] },
];
