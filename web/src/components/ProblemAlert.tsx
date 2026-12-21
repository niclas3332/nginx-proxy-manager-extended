import { CircleAlert } from "lucide-react";
import { lazy, Suspense } from "react";
import type { Problem } from "../api/client";
import { cn } from "../lib/cn";
import { fieldErrors } from "../lib/problem";
import { CodeBlock } from "./CodeBlock";

// The fixing action of a problem (e.g. "Open CrowdSec settings"): lazy, it pulls in settings forms and the host form.
const ProblemFix = lazy(() => import("./ProblemFix"));
const fixable = new Set([
  "crowdsec_disabled",
  "crowdsec_unreachable",
  "crowdsec_machine_required",
  "security_scan_disabled",
  "instance_refused",
  "fleet_wrong_role",
  "admin_host_required",
]);

/**
 * Shows an API problem: detail, hint, and the field errors that no form field displays.
 * <ProblemAlert problem={save.problem} fields={["name", "domains"]} />
 * fields = names shown next to inputs; without it every field error is listed here.
 * nginx_config_invalid shows the nginx output (detail) as a code block, with its line breaks.
 * A problem with a known fix (see ProblemFix) gets the button that fixes it, on the instance where it failed.
 */
export function ProblemAlert({ problem, fields, className }: { problem: Problem | null; fields?: string[]; className?: string }) {
  if (!problem) return null;
  const shown = new Set(fields ?? []);
  const rest = Object.entries(fieldErrors(problem)).filter(([k]) => !shown.has(k));
  const detail = problem.detail || problem.title || "The request failed.";
  if (problem.code === "nginx_config_invalid") {
    return (
      <div role="alert" className={cn("space-y-3 rounded-lg border border-danger/30 bg-danger-soft px-3.5 py-3 text-sm", className)}>
        <div className="flex gap-3">
          <CircleAlert className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
          <div className="min-w-0 space-y-1">
            <p className="font-medium">nginx rejected the new configuration. Nothing was changed.</p>
            {problem.hint && <p className="text-[13px] text-muted">{problem.hint}</p>}
          </div>
        </div>
        {problem.detail && <CodeBlock text={problem.detail} copy className="bg-surface" />}
      </div>
    );
  }
  return (
    <div role="alert" className={cn("flex gap-3 rounded-lg border border-danger/30 bg-danger-soft px-3.5 py-3 text-sm", className)}>
      <CircleAlert className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
      <div className="min-w-0 space-y-1">
        <p className="font-medium break-words">{detail}</p>
        {rest.length > 0 && (
          <ul className="list-disc space-y-0.5 pl-4 text-[13px]">
            {rest.map(([k, msg]) => (
              <li key={k}>
                <span className="font-mono">{k}</span>: {msg}
              </li>
            ))}
          </ul>
        )}
        {problem.hint && <p className="text-[13px] text-muted">{problem.hint}</p>}
        {fixable.has(problem.code) && (
          <div className="pt-1">
            <Suspense fallback={null}>
              <ProblemFix code={problem.code} />
            </Suspense>
          </div>
        )}
      </div>
    </div>
  );
}
