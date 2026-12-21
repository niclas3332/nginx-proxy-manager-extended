import { ExternalLink } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Badge } from "../../components/ui/badge";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format";
import { InstanceProvider, instancePath } from "../fleet/instance";
import { instanceFilterOf, instanceGroupOf } from "../fleet/FleetGrouping";
import type { Tagged } from "../fleet/lists";
import type { SecurityTarget } from "./api";
import { PackagesDialog } from "./PackagesDialog";
import { parseTarget, severities, targetLabel, targetParam } from "./model";
import { SeverityBadge } from "./SeverityBadge";

const statusLabels: Record<string, string> = {
  ok: "Scanned",
  no_lockfile: "No lockfile",
  no_version: "Nothing deployed",
  pending: "Waiting for the first scan",
  disabled: "Scanning off",
};

/** Status text of a target: "Scanned", "No lockfile", … and "Scan failed: <class>". */
export function statusText(t: Pick<SecurityTarget, "status" | "last_error">): string {
  if (t.status === "failed") return t.last_error ? `Scan failed: ${t.last_error}` : "Scan failed";
  return statusLabels[t.status] ?? t.status;
}

const statusTone = (status: string) => (status === "ok" ? "ok" : status === "failed" ? "danger" : status === "no_lockfile" ? "warn" : "neutral");

export const targetPath = (t: { kind: string; id: string }) => `/${t.kind === "app" ? "apps" : "sites"}/${encodeURIComponent(t.id)}`;

/** Every site and app with its scan state; the name button filters the findings below by that target. */
export function TargetsTable({
  targets,
  selected,
  onSelect,
  showInstance,
}: {
  targets: Tagged<SecurityTarget>[];
  /** The ?target= value in the URL. */
  selected: string | null;
  /** Gets the ?target= value of the clicked target (qualified with its instance when several are shown). */
  onSelect: (value: string) => void;
  /** The Instance column (a controller with All selected). */
  showInstance: boolean;
}) {
  const [packages, setPackages] = useState<Tagged<SecurityTarget> | null>(null);
  const sel = parseTarget(selected);
  const worst = (t: SecurityTarget) => severities.map((s) => String(t.counts[s]).padStart(8, "0")).join("");
  const table = useDataTable(targets, {
    search: (t) => [targetLabel(t.name, t.preview), t.version_label, (t.lockfiles ?? []).map((l) => l.path), showInstance ? t._instanceName : null],
    filters: [
      { key: "kind", label: "Kind", value: (t) => t.kind, labelOf: (k) => (k === "app" ? "App" : "Site"), kind: "chips" },
      { key: "status", label: "Status", value: (t) => t.status, labelOf: (s) => statusText({ status: s, last_error: "" }) },
      { key: "findings", label: "Findings", value: (t) => (severities.some((s) => t.counts[s] > 0) ? "open" : "none"), options: [{ value: "open", label: "Has open findings" }, { value: "none", label: "None" }] },
      ...(showInstance ? [instanceFilterOf(targets)] : []),
    ],
    sorts: {
      target: (t) => targetLabel(t.name, t.preview),
      instance: (t) => t._instanceName,
      findings: { value: worst, desc: true },
      status: (t) => statusText(t),
    },
    groups: [
      { key: "status", label: "Group by status", value: (t) => statusText({ status: t.status, last_error: "" }) },
      { key: "kind", label: "Group by kind", value: (t) => (t.kind === "app" ? "Apps" : "Sites") },
      ...(showInstance ? [instanceGroupOf<SecurityTarget>()] : []),
    ],
    url: "t.",
  });
  return (
    <>
      <DataTableToolbar table={table} label="Search sites and apps" placeholder="Search name, version or lockfile" />
      {table.empty ? <NoMatch table={table} what="sites or apps" /> : (
      <Table>
        <THead>
          <tr>
            <SortTH table={table} sortKey="target">Target</SortTH>
            {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
            <TH className="hidden sm:table-cell">Live version</TH>
            <TH>Lockfiles</TH>
            <SortTH table={table} sortKey="findings">Open findings</SortTH>
            <SortTH table={table} sortKey="status">Status</SortTH>
          </tr>
        </THead>
        <TBody>
          <DataTableRows
            table={table}
            colSpan={5 + (showInstance ? 1 : 0)}
            row={(t) => {
            // A preview row selects its site or app (with "Include previews" the findings list covers the previews then).
            const value = targetParam(t._instance, t.kind, t.id, showInstance);
            const lockfiles = t.lockfiles ?? [];
            const label = targetLabel(t.name, t.preview);
            const active = sel !== null && sel.kind === t.kind && sel.id === t.id && (sel.instance === undefined || sel.instance === t._instance) && !t.preview;
            return (
              <TR key={t.preview ? `${value}:${t.preview}` : value} className={cn(active && "bg-accent-soft/40")}>
                <TD className="max-w-48 align-top">
                  <button
                    type="button"
                    onClick={() => onSelect(value)}
                    aria-pressed={active}
                    className="block max-w-full truncate rounded text-left font-medium hover:underline"
                    title="Show the findings of this target"
                  >
                    {label}
                  </button>
                  <span className="mt-0.5 flex items-center gap-2 text-xs text-muted">
                    {t.kind === "app" ? "App" : "Site"}
                    <Link to={instancePath(t._instance, targetPath(t))} className="inline-flex items-center gap-0.5 text-accent hover:underline">
                      Open
                      <ExternalLink className="size-3" aria-hidden />
                      <span className="sr-only"> {label}</span>
                    </Link>
                  </span>
                </TD>
                {showInstance && (
                  <TD className="max-w-32 align-top">
                    <span className="block truncate text-[13px]">{t._instanceName}</span>
                  </TD>
                )}
                <TD className="hidden align-top text-[13px] sm:table-cell">{t.version_label || <span className="text-muted">–</span>}</TD>
                <TD className="max-w-80 align-top text-[13px]">
                  {lockfiles.length === 0 ? (
                    <span className="text-muted">None</span>
                  ) : (
                    <ul className="space-y-1.5">
                      {lockfiles.map((l) => (
                        <li key={l.path}>
                          <span className="font-mono text-xs break-all">{l.path}</span>{" "}
                          <span className="text-muted">
                            ({l.kind}, {formatNumber(l.packages)} packages)
                          </span>
                          {l.error && <span className="block text-danger">{l.error}</span>}
                          {l.note && <span className="block text-muted">{l.note}</span>}
                        </li>
                      ))}
                    </ul>
                  )}
                  {t.packages > 0 && (
                    <button type="button" onClick={() => setPackages(t)} className="mt-1.5 rounded text-accent hover:underline">
                      Packages ({formatNumber(t.packages)})
                      <span className="sr-only"> of {label}</span>
                    </button>
                  )}
                </TD>
                <TD className="align-top">
                  <span className="flex flex-wrap gap-1">
                    {severities.map((s) => (t.counts[s] > 0 ? <SeverityBadge key={s} severity={s} count={t.counts[s]} /> : null))}
                    {severities.every((s) => t.counts[s] === 0) && <span className="text-[13px] text-muted">None</span>}
                  </span>
                </TD>
                <TD className="align-top">
                  <Badge tone={statusTone(t.status)}>{statusText(t)}</Badge>
                  {t.status === "no_lockfile" && (
                    <span className="mt-1 block max-w-56 text-xs text-muted">Add your lockfile in a .npme folder to get security scans; see README → Security scanning.</span>
                  )}
                  {t.note && <span className="mt-1 block max-w-56 text-xs text-muted">{t.note}</span>}
                  {t.last_success_at && (
                    <span className="mt-1 block text-xs text-muted" title={formatDateTime(t.last_success_at)}>
                      Last scan {formatRelative(t.last_success_at)}
                    </span>
                  )}
                </TD>
              </TR>
            );
            }}
          />
        </TBody>
      </Table>
      )}
      {packages && (
        <InstanceProvider value={packages._instance}>
          <PackagesDialog target={{ kind: packages.kind as "site" | "app", id: packages.id, name: packages.name, preview: packages.preview }} onClose={() => setPackages(null)} />
        </InstanceProvider>
      )}
    </>
  );
}
