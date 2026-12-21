// Why an address was blocked (owner UX round 2026-12-21, item 21): the requests of the address that led to a block,
// on the instance that made the block (its origin; All when the origin is not known): the stored single requests in a
// window that ends at the block's start, refused requests left out (blocked:is:none), rule hits first. Never the
// refused requests after the block (444 or the block response), which say nothing about the cause.
import { ExternalLink } from "lucide-react";
import { useMemo, type ReactNode } from "react";
import { Link } from "react-router";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { ApiError } from "../../api/client";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import type { AnalyticsRequest } from "../analytics/api";
import { encodeCond, type Cond } from "../analytics/conds";
import { DEFAULT_STATE, toSearch, type AnalyticsState } from "../analytics/state";
import { listPath, type InstanceRef } from "../fleet/instance";
import { useLiveFleet, type Selection } from "../fleet/lists";
import { ruleLabel } from "./labels";

/** Requests shown inline; "Open in Analytics" shows the rest. */
export const EVIDENCE_LIMIT = 20;
/** Default length of the window before the block (minutes): longer than the scanner's default window of 10 minutes. */
export const EVIDENCE_WINDOW_MINUTES = 60;
/** The window ends a little after the block's start: the request that triggered it is stored at about the same time. */
const AFTER_MS = 2000;

/** The window of a block that started at (unix ms): [at − minutes, at + 2 s). */
export function evidenceRange(at: number, minutes = EVIDENCE_WINDOW_MINUTES): { from: number; to: number } {
  return { from: at - minutes * 60_000, to: at + AFTER_MS };
}

/** The conditions of the evidence: the address, not refused. */
export function evidenceConds(ip: string): Cond[] {
  return [
    { field: "ip", op: "is", values: [ip] },
    { field: "blocked", op: "is", values: ["none"] },
  ];
}

/** Link to exactly the evidence filter in Analytics → Requests on origin (undefined = All). */
export function evidenceHref(ip: string, at: number, origin: InstanceRef | undefined, minutes = EVIDENCE_WINDOW_MINUTES): string {
  const { from, to } = evidenceRange(at, minutes);
  const s: AnalyticsState = { ...DEFAULT_STATE, traffic: "all", range: "custom", from, to, conds: evidenceConds(ip) };
  return listPath(origin, `/analytics/requests?${toSearch(s).toString()}`);
}

/** Rule hits first (the requests a rule counted), then the newest first. */
export function evidenceOrder<T extends Pick<AnalyticsRequest, "rule" | "ts">>(rows: readonly T[]): T[] {
  const hit = (r: T) => (r.rule && r.rule !== "none" ? 0 : 1);
  return [...rows].sort((a, b) => hit(a) - hit(b) || b.ts - a.ts);
}

function selectionOfRef(ref: InstanceRef | undefined): Selection {
  if (ref === undefined) return "all";
  return ref === null ? "local" : ref;
}

const RETENTION = "range_outside_raw_retention";
const OFF = "analytics_unavailable";

/**
 * The requests that led to the block of ip that started at (unix ms), on origin (the instance that made the block;
 * undefined = every instance). minutes: the window before the block. compact leaves out the user agent column.
 */
export function BlockEvidence({ ip, at, origin, minutes = EVIDENCE_WINDOW_MINUTES, compact = false }: { ip: string; at: number; origin?: InstanceRef; minutes?: number; compact?: boolean }) {
  const { from, to } = evidenceRange(at, minutes);
  const query = { from: String(from), to: String(to), bots: "include", traffic: "all", filter: evidenceConds(ip).map(encodeCond), limit: "100" };
  const selection = selectionOfRef(origin);
  const list = useLiveFleet<AnalyticsRequest>("list-analytics-requests", query, (b) => (b as { items?: AnalyticsRequest[] | null }).items ?? [], {
    key: ["analytics", "block-evidence", ip, from, to],
    selection,
    retry: (n, e) => !(e instanceof ApiError && (e.problem.code === RETENTION || e.problem.code === OFF)) && n < 2,
  });
  const rows = useMemo(() => evidenceOrder(list.query.data ?? []), [list.query.data]);
  const href = evidenceHref(ip, at, origin, minutes);
  const errs = [...(list.instances ?? []).map((i) => i.error ?? ""), list.query.error instanceof ApiError ? list.query.error.problem.code : ""].filter(Boolean);
  const several = (list.instances?.length ?? 0) > 1;

  let body;
  if (list.query.isPending) body = <SkeletonRows rows={3} />;
  else if (rows.length === 0 && errs.includes(RETENTION)) body = <Note>The requests before this block are older than the stored single requests (raw retention), so they are gone.</Note>;
  else if (rows.length === 0 && errs.includes(OFF)) body = <Note>Analytics storage is off, so npme has no single requests to show.</Note>;
  else if (rows.length === 0 && list.query.isError) body = <ProblemAlert problem={toProblem(list.query.error)} />;
  else if (rows.length === 0)
    body = (
      <Note>
        No stored request of this address in the {minutes} minutes before the block. The block may come from a range, a manual block, CrowdSec or a host
        whose privacy level stores no addresses.
      </Note>
    );
  else
    body = (
      <Table>
        <THead>
          <tr>
            <TH>Time</TH>
            {several && <TH>Instance</TH>}
            <TH>Host</TH>
            <TH>Request</TH>
            <TH className="text-right">Status</TH>
            {!compact && <TH className="hidden lg:table-cell">User agent</TH>}
            <TH>Rule</TH>
          </tr>
        </THead>
        <TBody>
          {rows.slice(0, EVIDENCE_LIMIT).map((r) => (
            <TR key={`${r._instance ?? "local"}:${r.id}`}>
              <TD className="text-[13px] whitespace-nowrap tabular-nums">{formatDateTime(r.ts)}</TD>
              {several && <TD className="max-w-28 truncate text-[13px]">{r._instanceName}</TD>}
              <TD className="max-w-40 truncate text-[13px]" title={r.domain}>
                {r.domain || "–"}
              </TD>
              <TD className="max-w-72 truncate font-mono text-xs" title={`${r.method} ${r.path}${r.query ? `?${r.query}` : ""}`}>
                {r.method} {r.path}
                {r.query ? `?${r.query}` : ""}
              </TD>
              <TD className="text-right text-[13px] tabular-nums">{r.status}</TD>
              {!compact && (
                <TD className="hidden max-w-56 truncate text-xs text-muted lg:table-cell" title={r.user_agent}>
                  {r.user_agent || "–"}
                </TD>
              )}
              <TD className="text-[13px]">{r.rule && r.rule !== "none" ? <Badge tone="warn">{ruleLabel(r.rule)}</Badge> : <span className="text-muted">–</span>}</TD>
            </TR>
          ))}
        </TBody>
      </Table>
    );

  return (
    <div className="space-y-2">
      {body}
      <p className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
        <span>
          {rows.length > EVIDENCE_LIMIT ? `The first ${EVIDENCE_LIMIT} of ${rows.length >= 100 ? "100+" : rows.length} requests` : "Requests"} in the {minutes} minutes
          before the block, refused ones left out, rule hits first.
        </span>
        <Link to={href} className="inline-flex items-center gap-1 font-medium text-accent hover:underline">
          Open in Analytics
          <ExternalLink className="size-3" aria-hidden />
        </Link>
      </p>
    </div>
  );
}

function Note({ children }: { children: ReactNode }) {
  return <p className="rounded-md border border-line bg-raised/50 px-3 py-2 text-[13px] text-muted">{children}</p>;
}
