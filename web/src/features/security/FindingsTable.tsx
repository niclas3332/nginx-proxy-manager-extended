import { useState } from "react";
import { Badge } from "../../components/ui/badge";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatRelative } from "../../lib/format";
import { InstanceProvider } from "../fleet/instance";
import { instanceFilterOf, instanceGroupOf } from "../fleet/FleetGrouping";
import type { Tagged } from "../fleet/lists";
import type { SecurityFinding } from "./api";
import { FindingDialog } from "./FindingDialog";
import { asSeverity, severityRank, targetLabel, usageHint } from "./model";
import { SeverityBadge, severityLabel } from "./SeverityBadge";

/** The CVE alias shown next to a GHSA/MAL ID (the first one that starts with CVE-). */
const cveAlias = (f: SecurityFinding) => (f.aliases ?? []).find((a) => a.startsWith("CVE-"));

const targetText = (f: SecurityFinding) => (f.target.name ? targetLabel(f.target.name, f.preview) : "deleted");

/**
 * Findings, worst first; the vulnerability ID opens the details. The filters above the table ask the server (package
 * search included); sorting and grouping work on the loaded findings.
 */
export function FindingsTable({ findings, showInstance }: { findings: Tagged<SecurityFinding>[]; showInstance: boolean }) {
  const [open, setOpen] = useState<{ id: string; instance: Tagged<SecurityFinding>["_instance"] } | null>(null);
  const table = useDataTable(findings, {
    filters: [
      { key: "fix", label: "Fix", value: (f) => (f.fixed_version ? "fix" : "none"), options: [{ value: "fix", label: "Fix available" }, { value: "none", label: "No fix yet" }] },
      ...(showInstance ? [instanceFilterOf(findings)] : []),
    ],
    sorts: {
      severity: (f) => severityRank(asSeverity(f.severity)),
      package: (f) => f.package,
      vuln: (f) => f.vulnerability_id,
      seen: { value: (f) => Date.parse(f.first_seen_at), desc: true },
      target: targetText,
      instance: (f) => f._instanceName,
    },
    groups: [
      { key: "package", label: "Group by package", value: (f) => f.package },
      { key: "target", label: "Group by target", value: targetText },
      { key: "severity", label: "Group by severity", value: (f) => ({ key: String(severityRank(asSeverity(f.severity))), name: severityLabel(asSeverity(f.severity)) }) },
      ...(showInstance ? [instanceGroupOf<SecurityFinding>()] : []),
    ],
    url: "f.",
  });
  return (
    <>
      <DataTableToolbar table={table} label="Search findings" />
      {table.empty ? <NoMatch table={table} what="findings" /> : (
      <Table>
        <THead>
          <tr>
            <SortTH table={table} sortKey="severity">Severity</SortTH>
            <SortTH table={table} sortKey="package">Package</SortTH>
            <SortTH table={table} sortKey="vuln">Vulnerability</SortTH>
            <TH className="hidden lg:table-cell">Fixed in</TH>
            <SortTH table={table} sortKey="seen" className="hidden md:table-cell">First seen</SortTH>
            <SortTH table={table} sortKey="target" className="hidden sm:table-cell">Target</SortTH>
            {showInstance && <SortTH table={table} sortKey="instance" className="hidden sm:table-cell">Instance</SortTH>}
          </tr>
        </THead>
        <TBody>
          <DataTableRows
            table={table}
            colSpan={6 + (showInstance ? 1 : 0)}
            row={(f) => {
            const cve = cveAlias(f);
            return (
              <TR key={`${f._instance ?? "local"}:${f.id}`} className={f.resolved_at ? "opacity-70" : undefined}>
                <TD className="align-top">
                  <SeverityBadge severity={f.severity} />
                </TD>
                <TD className="max-w-56 align-top">
                  <span className="block font-mono text-[13px] font-medium break-all">{f.package}</span>
                  <span className="block font-mono text-xs text-muted">{(f.versions ?? []).join(", ")}</span>
                  <span className="mt-1 flex flex-wrap gap-1">
                    {f.dev && <Badge>Dev</Badge>}
                    {f.malicious && <Badge tone="danger">Malicious package</Badge>}
                  </span>
                  {usageHint(f.usage) && <span className="mt-1 block text-xs text-muted">{usageHint(f.usage)}</span>}
                </TD>
                <TD className="max-w-80 align-top">
                  <button type="button" onClick={() => setOpen({ id: f.id, instance: f._instance })} className="rounded text-left font-mono text-[13px] font-medium text-accent hover:underline">
                    {f.vulnerability_id}
                    <span className="sr-only"> in {f.package}: show details</span>
                  </button>
                  {cve && <span className="ml-1.5 font-mono text-xs text-muted">{cve}</span>}
                  <span className="mt-0.5 block text-[13px] text-muted">{f.summary}</span>
                  {f.resolved_at && (
                    <span className="mt-0.5 block text-xs text-ok" title={formatDateTime(f.resolved_at)}>
                      Resolved {formatRelative(f.resolved_at)}
                    </span>
                  )}
                </TD>
                <TD className="hidden align-top font-mono text-[13px] lg:table-cell">{f.fixed_version || <span className="font-sans text-muted">None yet</span>}</TD>
                <TD className="hidden align-top text-[13px] whitespace-nowrap md:table-cell">
                  <span title={formatDateTime(f.first_seen_at)}>{formatRelative(f.first_seen_at)}</span>
                </TD>
                <TD className="hidden align-top text-[13px] sm:table-cell">
                  {f.target.name ? targetLabel(f.target.name, f.preview) : <span className="text-muted">deleted</span>}
                  <span className="block text-xs text-muted">{f.target.kind === "app" ? "App" : "Site"}</span>
                </TD>
                {showInstance && <TD className="hidden max-w-32 align-top text-[13px] sm:table-cell">{f._instanceName}</TD>}
              </TR>
            );
            }}
          />
        </TBody>
      </Table>
      )}
      {open && (
        <InstanceProvider value={open.instance}>
          <FindingDialog id={open.id} onClose={() => setOpen(null)} />
        </InstanceProvider>
      )}
    </>
  );
}
