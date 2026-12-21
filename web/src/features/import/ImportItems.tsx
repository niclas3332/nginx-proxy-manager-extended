import { ChevronRight, CircleX, Info, TriangleAlert } from "lucide-react";
import { Fragment, useState } from "react";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Checkbox } from "../../components/ui/checkbox";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import type { ImportIssue, ImportItem } from "./api";

/** Item kinds in the order of the tabs; label = plural for the tab. */
export const kinds: { kind: string; label: string }[] = [
  { kind: "proxy_host", label: "Proxy hosts" },
  { kind: "redirection_host", label: "Redirections" },
  { kind: "dead_host", label: "404 hosts" },
  { kind: "stream", label: "Streams" },
  { kind: "access_list", label: "Access lists" },
  { kind: "certificate", label: "Certificates" },
  { kind: "dns_credential", label: "DNS credentials" },
];

const status: Record<string, { label: string; tone: BadgeTone; why?: string }> = {
  new: { label: "New", tone: "accent" },
  exists: { label: "In npme", tone: "neutral", why: "Already in npme; the existing object is used." },
  merged: { label: "Merged", tone: "neutral", why: "Same certificate as another item, which is imported instead." },
  blocked: { label: "Blocked", tone: "danger", why: "Cannot be imported; open the row to see why." },
};

function statusOf(s: string) {
  return status[s] ?? { label: s, tone: "neutral" as BadgeTone };
}

function SeverityIcon({ severity }: { severity: string }) {
  if (severity === "blocking") return <CircleX className="mt-0.5 size-4 shrink-0 text-danger" aria-label="Blocking" />;
  if (severity === "warning") return <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-label="Warning" />;
  return <Info className="mt-0.5 size-4 shrink-0 text-muted" aria-label="Info" />;
}

/** Issue count with the icon of the worst severity. */
function IssueCount({ issues }: { issues: ImportIssue[] }) {
  if (issues.length === 0) return <span className="text-xs text-muted">–</span>;
  const worst = issues.some((i) => i.severity === "blocking") ? "blocking" : issues.some((i) => i.severity === "warning") ? "warning" : "info";
  return (
    <span className="flex items-center gap-1 text-[13px]">
      <SeverityIcon severity={worst} />
      {issues.length}
    </span>
  );
}

function Details({ item, names }: { item: ImportItem; names: Map<string, string> }) {
  const issues = item.issues ?? [];
  const deps = item.depends_on ?? [];
  const label = (key: string) => (names.has(key) ? `${names.get(key)} (${key})` : key);
  return (
    <div className="space-y-2.5 text-[13px]">
      <p className="text-muted sm:hidden">{item.summary}</p>
      {issues.length > 0 ? (
        <ul className="space-y-1.5">
          {issues.map((is, i) => (
            <li key={i} className="flex gap-2">
              <SeverityIcon severity={is.severity} />
              <span className="min-w-0 break-words">{is.message}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-muted">No issues.</p>
      )}
      <dl className="space-y-1 text-muted">
        <div>
          <dt className="inline">NPM key </dt>
          <dd className="inline font-mono text-xs text-ink">{item.key}</dd>
        </div>
        {deps.length > 0 && (
          <div>
            <dt className="inline">Needs </dt>
            <dd className="inline text-ink">{deps.map(label).join(", ")}</dd>
            <span> (included automatically)</span>
          </div>
        )}
        {item.merged_into && (
          <div>
            <dt className="inline">Imported as </dt>
            <dd className="inline text-ink">{label(item.merged_into)}</dd>
          </div>
        )}
        {item.has_snippet && <p>Has an nginx snippet (advanced configuration). Check it after the import.</p>}
      </dl>
    </div>
  );
}

/**
 * The plan items of one tab. Only new items can be selected; selecting an item also imports what it depends on.
 * A row opens a list of its issues (as text).
 */
export function ImportItems({
  items,
  names,
  selected,
  onSelect,
}: {
  items: ImportItem[];
  /** Item names by key, for the dependencies (which can be in another tab). */
  names: Map<string, string>;
  selected: Set<string>;
  onSelect: (keys: string[], on: boolean) => void;
}) {
  const [open, setOpen] = useState<string | null>(null);
  const table = useDataTable(items, {
    search: (i) => [i.name, i.summary, i.key, (i.issues ?? []).map((x) => x.message)],
    filters: [
      { key: "status", label: "Status", value: (i) => i.status, labelOf: (s) => statusOf(s).label, kind: "chips" },
      { key: "issues", label: "Issues", value: (i) => [...new Set((i.issues ?? []).map((x) => x.severity))], options: [{ value: "blocking", label: "Blocking" }, { value: "warning", label: "Warning" }, { value: "info", label: "Info" }] },
    ],
    sorts: {
      name: (i) => i.name,
      status: (i) => statusOf(i.status).label,
      enabled: (i) => (i.enabled ? 0 : 1),
      issues: { value: (i) => i.issues?.length ?? 0, desc: true },
    },
  });
  if (items.length === 0) return <p className="rounded-xl border border-dashed border-line px-3 py-6 text-center text-sm text-muted">No items.</p>;

  // "Select all" acts on the new items the search and filters show.
  const selectable = table.rows.filter((i) => i.status === "new").map((i) => i.key);
  const chosen = selectable.filter((k) => selected.has(k)).length;
  const all = chosen > 0 && chosen === selectable.length ? true : chosen > 0 ? "indeterminate" : false;

  return (
    <>
    {items.length > 5 && <DataTableToolbar table={table} label="Search the items" placeholder="Search name, summary or issue" />}
    {table.empty ? <NoMatch table={table} what="items" /> : (
    <Table>
      <THead>
        <tr>
          <TH className="w-10 pr-0">
            <Checkbox
              checked={all}
              disabled={selectable.length === 0}
              onCheckedChange={() => onSelect(selectable, all !== true)}
              aria-label="Select all new items in this list"
            />
          </TH>
          <SortTH table={table} sortKey="name">Name</SortTH>
          <TH className="hidden md:table-cell">Summary</TH>
          <SortTH table={table} sortKey="status">Status</SortTH>
          <SortTH table={table} sortKey="enabled" className="hidden lg:table-cell">In NPM</SortTH>
          <SortTH table={table} sortKey="issues" className="hidden sm:table-cell">Issues</SortTH>
        </tr>
      </THead>
      <TBody>
        <DataTableRows
          table={table}
          colSpan={6}
          row={(it) => {
          const expanded = open === it.key;
          const st = statusOf(it.status);
          const id = `import-item-${it.key.replace(/[^\w-]/g, "-")}`;
          return (
            <Fragment key={it.key}>
              <TR className={cn(expanded && "bg-raised/40")}>
                <TD className="w-10 pr-0">
                  <Checkbox
                    checked={selected.has(it.key)}
                    disabled={it.status !== "new"}
                    onCheckedChange={(c) => onSelect([it.key], c === true)}
                    aria-label={`Import ${it.name}`}
                    title={st.why}
                  />
                </TD>
                <TD className="max-w-56 sm:max-w-72">
                  <button
                    type="button"
                    onClick={() => setOpen(expanded ? null : it.key)}
                    aria-expanded={expanded}
                    aria-controls={id}
                    className="flex max-w-full items-start gap-1.5 rounded text-left"
                  >
                    <ChevronRight className={cn("mt-0.5 size-4 shrink-0 text-muted transition-transform", expanded && "rotate-90")} aria-hidden />
                    <span className="min-w-0">
                      <span className="block truncate font-medium hover:underline">{it.name}</span>
                      <span className="block truncate text-xs text-muted md:hidden">{it.summary}</span>
                    </span>
                  </button>
                </TD>
                <TD className="hidden max-w-80 md:table-cell">
                  <span className="line-clamp-2 text-[13px] break-words text-muted">{it.summary}</span>
                </TD>
                <TD>
                  <Badge tone={st.tone} dot>
                    {st.label}
                  </Badge>
                </TD>
                <TD className="hidden text-[13px] lg:table-cell">
                  {it.enabled ? "Enabled" : <span className="text-muted">Disabled</span>}
                </TD>
                <TD className="hidden sm:table-cell">
                  <IssueCount issues={it.issues ?? []} />
                </TD>
              </TR>
              {expanded && (
                <tr id={id} className="bg-raised/40">
                  <td colSpan={6} className="px-3 pt-1 pb-3 pl-[3.25rem]">
                    <Details item={it} names={names} />
                  </td>
                </tr>
              )}
            </Fragment>
          );
          }}
        />
      </TBody>
    </Table>
    )}
    </>
  );
}
