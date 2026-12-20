import { useState } from "react";
import { Badge } from "../../components/ui/badge";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatRelative } from "../../lib/format";
import { InstanceProvider } from "../fleet/instance";
import type { Tagged } from "../fleet/lists";
import type { SecurityFinding } from "./api";
import { FindingDialog } from "./FindingDialog";
import { targetLabel, usageHint } from "./model";
import { SeverityBadge } from "./SeverityBadge";

/** The CVE alias shown next to a GHSA/MAL ID (the first one that starts with CVE-). */
const cveAlias = (f: SecurityFinding) => (f.aliases ?? []).find((a) => a.startsWith("CVE-"));

/** Findings, worst first; the vulnerability ID opens the details. */
export function FindingsTable({ findings, showInstance }: { findings: Tagged<SecurityFinding>[]; showInstance: boolean }) {
  const [open, setOpen] = useState<{ id: string; instance: Tagged<SecurityFinding>["_instance"] } | null>(null);
  return (
    <>
      <Table>
        <THead>
          <tr>
            <TH>Severity</TH>
            <TH>Package</TH>
            <TH>Vulnerability</TH>
            <TH className="hidden lg:table-cell">Fixed in</TH>
            <TH className="hidden md:table-cell">First seen</TH>
            <TH className="hidden sm:table-cell">Target</TH>
            {showInstance && <TH className="hidden sm:table-cell">Instance</TH>}
          </tr>
        </THead>
        <TBody>
          {findings.map((f) => {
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
          })}
        </TBody>
      </Table>
      {open && (
        <InstanceProvider value={open.instance}>
          <FindingDialog id={open.id} onClose={() => setOpen(null)} />
        </InstanceProvider>
      )}
    </>
  );
}
