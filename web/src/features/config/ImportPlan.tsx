import { ChevronRight } from "lucide-react";
import { useState } from "react";
import { CodeBlock } from "../../components/CodeBlock";
import { DiffView } from "../../components/DiffView";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import type { ConfigImportResult, ConfigItem, ConfigMessage } from "./api";

const statusTone: Record<ConfigItem["status"], BadgeTone> = { new: "accent", update: "warn", unchanged: "neutral", blocked: "danger" };
const kindLabel: Record<ConfigItem["kind"], string> = {
  network: "Network",
  proxy_profile: "Proxy profile",
  access_list: "Access list",
  dns_credential: "DNS credential",
  certificate: "Certificate",
  host: "Host",
  site: "Site",
  app: "App",
  git_source: "Git source",
  notification_channel: "Notification channel",
  notification_rule: "Notification rule",
  uptime_monitor: "Uptime monitor",
  status_page: "Status page",
  setting: "Setting",
};
const severityClass: Record<ConfigMessage["severity"], string> = { info: "text-muted", warning: "text-warn", blocking: "text-danger" };

/** The result of a dry run: counts, every document object with its status and messages, and the nginx diff. */
export function ImportPlan({ plan }: { plan: ConfigImportResult }) {
  const [showDiff, setShowDiff] = useState(false);
  const items = plan.items ?? [];
  const c = plan.counts;
  const table = useDataTable(items, {
    search: (i) => [i.name, kindLabel[i.kind], (i.messages ?? []).map((m) => m.text)],
    filters: [
      { key: "status", label: "Status", value: (i) => i.status, kind: "chips" },
      { key: "kind", label: "Kind", value: (i) => i.kind, labelOf: (k) => kindLabel[k as ConfigItem["kind"]] ?? k },
      { key: "messages", label: "Messages", value: (i) => [...new Set((i.messages ?? []).map((m) => m.severity))], options: [{ value: "blocking", label: "Blocking" }, { value: "warning", label: "Warning" }, { value: "info", label: "Info" }] },
    ],
    sorts: { kind: (i) => kindLabel[i.kind], name: (i) => i.name, status: (i) => i.status },
    groups: [{ key: "kind", label: "Group by kind", value: (i) => kindLabel[i.kind] }],
  });
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2">
        <Badge tone="accent" dot>
          {c.new} new
        </Badge>
        <Badge tone="warn" dot>
          {c.update} to update
        </Badge>
        <Badge dot>{c.unchanged} unchanged</Badge>
        <Badge tone="danger" dot>
          {c.blocked} blocked
        </Badge>
      </div>
      {items.length > 0 && <DataTableToolbar table={table} label="Search the import plan" placeholder="Search name, kind or message" />}
      {items.length > 0 && table.empty && <NoMatch table={table} what="objects" />}
      {items.length > 0 && !table.empty && (
        <div className="overflow-x-auto">
          <Table>
            <THead>
              <TR>
                <SortTH table={table} sortKey="kind">Kind</SortTH>
                <SortTH table={table} sortKey="name">Name</SortTH>
                <SortTH table={table} sortKey="status">Status</SortTH>
                <TH>Messages</TH>
              </TR>
            </THead>
            <TBody>
              <DataTableRows
                table={table}
                colSpan={4}
                row={(i) => (
                <TR key={`${i.kind}:${i.name}:${items.indexOf(i)}`}>
                  <TD className="whitespace-nowrap">{kindLabel[i.kind]}</TD>
                  <TD className="break-all">{i.name}</TD>
                  <TD>
                    <Badge tone={statusTone[i.status]}>{i.status}</Badge>
                  </TD>
                  <TD>
                    <ul className="space-y-0.5 text-[13px]">
                      {(i.messages ?? []).map((m, k) => (
                        <li key={k} className={cn("break-words", severityClass[m.severity])}>
                          {m.text}
                        </li>
                      ))}
                    </ul>
                  </TD>
                </TR>
                )}
              />
            </TBody>
          </Table>
        </div>
      )}
      {plan.nginx_output && (
        <div className="space-y-2">
          <p className="text-[13px] text-danger">nginx rejected the configuration of this import. Fix or leave out the host that the output names.</p>
          <CodeBlock text={plan.nginx_output} />
        </div>
      )}
      {plan.diff ? (
        <div className="space-y-2">
          <Button variant="ghost" size="sm" onClick={() => setShowDiff((o) => !o)} aria-expanded={showDiff}>
            <ChevronRight className={cn("transition-transform", showDiff && "rotate-90")} aria-hidden />
            {showDiff ? "Hide nginx changes" : "Show nginx changes"}
          </Button>
          {showDiff && <DiffView diff={plan.diff} />}
        </div>
      ) : (
        <p className="text-[13px] text-muted">The import does not change the nginx configuration.</p>
      )}
    </div>
  );
}

