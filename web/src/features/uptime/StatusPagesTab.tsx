import { CloudOff, ExternalLink, Gauge, Lock, Server } from "lucide-react";
import { useState } from "react";
import { EmptyState } from "../../components/EmptyState";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable, type GroupDef } from "../../components/ui/data-table";
import { Table, TBody, TD, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider } from "../fleet/instance";
import { InstanceTabs, inSelection, instanceKey, instancesInSelection } from "../fleet/InstanceTabs";
import { rowKey, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { hostsQuery, type Host } from "../hosts/api";
import { statusPagesQuery, type StatusPage } from "./api";
import { StatusPageDialog } from "./StatusPageDialog";

/** Public address of a status host: its first domain without wildcard; https when it has a certificate. */
function publicURL(h: Host): string | null {
  const domain = h.domains?.find((d) => !d.includes("*"));
  if (!domain) return null;
  return `${h.certificate_id ? "https" : "http"}://${domain}/`;
}

function HostCell({ page, hosts }: { page: Tagged<StatusPage>; hosts: Map<string, Tagged<Host>> | null }) {
  if (!page.host_id) return <span className="text-[13px] text-muted">Draft — no host</span>;
  const h = hosts?.get(`${page._instance ?? "local"}:${page.host_id}`);
  const url = h ? publicURL(h) : null;
  if (!h || !url) return <span className="text-[13px] text-muted">{h?.name ?? "Status host"}</span>;
  const text = url.replace(/^https?:\/\//, "").replace(/\/$/, "");
  // The public page of another instance belongs to that instance's own domain and network: shown as text only.
  if (page._instance !== null) return <span className="block truncate font-mono text-[12.5px]">{text}</span>;
  return (
    <a
      href={url}
      target="_blank"
      rel="noreferrer noopener"
      className="relative z-10 inline-flex max-w-full items-center gap-1 font-mono text-[12.5px] text-accent hover:underline"
    >
      <span className="truncate">{text}</span>
      <ExternalLink className="size-3.5 shrink-0" aria-hidden />
      <span className="sr-only"> (opens in a new tab)</span>
    </a>
  );
}

/** Count of the page's monitors; remote entries the fleet controller has a problem with are counted apart. */
function MonitorsCell({ page }: { page: StatusPage }) {
  const list = page.monitors ?? [];
  const remote = list.filter((m) => m.instance || m.instance_name).length;
  const problems = list.filter((m) => m.error).length;
  return (
    <span className="flex flex-col gap-0.5">
      <span className="tabular-nums">
        {list.length}
        {remote > 0 && <span className="text-muted"> · {remote} from other instances</span>}
      </span>
      {problems > 0 && (
        <span className="inline-flex items-center gap-1 text-xs text-warn">
          <CloudOff className="size-3.5 shrink-0" aria-hidden />
          {problems === 1 ? "1 cannot be updated" : `${problems} cannot be updated`}
        </span>
      )}
    </span>
  );
}

/** Address text of a page for search and sort: the status host's public address, its name, or "Draft". */
function addressText(page: Tagged<StatusPage>, hosts: Map<string, Tagged<Host>> | null): string {
  if (!page.host_id) return "";
  const h = hosts?.get(`${page._instance ?? "local"}:${page.host_id}`);
  if (!h) return "";
  return publicURL(h)?.replace(/^https?:\/\//, "").replace(/\/$/, "") ?? h.name;
}

/**
 * /uptime/status-pages: the public status pages, with instance tabs on a controller and search, a published/draft
 * filter, sortable columns and grouping. `adding` opens the create dialog (the page header's button); onAddingChange
 * closes it.
 */
export function StatusPagesTab({ adding, onAddingChange }: { adding: boolean; onAddingChange: (v: boolean) => void }) {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const canRead = can("uptime:read", "*");
  const { query: pages, instances } = useMergedList({
    op: "list-status-pages",
    local: statusPagesQuery,
    pick: (b) => (b as { status_pages?: StatusPage[] | null }).status_pages ?? [],
    enabled: canRead,
    selection: "all",
  });
  const { query: hosts } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
    enabled: can("hosts:read"),
    selection: "all",
  });
  const readOnlyInstances = useReadOnlyInstances(instances);
  const showInstance = fleet.isController && selection.value === "all";
  // Key of the opened page (rowKey); the dialog gets the latest copy from the list.
  const [editing, setEditing] = useState<string | null>(null);
  const hostMap = hosts.data ? new Map(hosts.data.map((h) => [`${h._instance ?? "local"}:${h.id}`, h])) : null;
  const opened = editing ? pages.data?.find((p) => rowKey(p) === editing) : undefined;
  const rows = inSelection(pages.data ?? [], selection.value);
  const groups: GroupDef<Tagged<StatusPage>>[] = showInstance ? [{ key: "instance", label: "Group by instance", value: (p) => ({ key: instanceKey(p), name: p._instanceName }) }] : [];
  const table = useDataTable(rows, {
    search: (p) => [p.name, p.title, p._instanceName, addressText(p, hostMap), ...(p.monitors ?? []).map((m) => m.label)],
    filters: [
      {
        key: "published",
        label: "Show",
        kind: "chips",
        value: (p) => (p.host_id ? "published" : "draft"),
        options: [
          { value: "published", label: "Published" },
          { value: "draft", label: "Drafts" },
        ],
      },
    ],
    groups,
    sorts: {
      name: (p) => p.name,
      instance: (p) => p._instanceName,
      address: (p) => addressText(p, hostMap) || null,
      monitors: { value: (p) => (p.monitors ?? []).length, desc: true },
      updated: { value: (p) => Date.parse(p.updated_at), desc: true },
    },
    initial: { sort: { key: "name", dir: "asc" } },
    url: "sp.",
  });

  if (!canRead) {
    return (
      <EmptyState icon={<Lock />} title="No access" description="Status pages need the uptime:read permission on all hosts." />
    );
  }

  return (
    <>
      <InstanceTabs items={pages.data ?? []} className="mb-3" />
      <InstanceBanners instances={instancesInSelection(instances, selection.value)} what="status pages" />
      <QueryState
        query={pages}
        empty={
          <EmptyState
            icon={<Gauge />}
            title="No status pages yet"
            description="A status page shows visitors whether your services are up, under your own domain. It lists only the monitors you choose, with a label you pick."
            action={can("uptime:write", "*") && <Button onClick={() => onAddingChange(true)}>Add status page</Button>}
          />
        }
      >
        {() =>
          rows.length === 0 ? (
            <EmptyState icon={<Server />} title={`No status pages on ${fleet.nameOf(selection.value === "local" ? null : selection.value)}`} description="The All instances tab lists the status pages of every instance." />
          ) : (
            <>
              <DataTableToolbar table={table} label="Search status pages" placeholder="Search name, title, address or monitor" />
              {table.empty ? (
                <NoMatch table={table} what="status pages" />
              ) : (
                <Table>
                  <THead>
                    <tr>
                      <SortTH table={table} sortKey="name">
                        Name
                      </SortTH>
                      {showInstance && (
                        <SortTH table={table} sortKey="instance">
                          Instance
                        </SortTH>
                      )}
                      <SortTH table={table} sortKey="address">
                        Address
                      </SortTH>
                      <SortTH table={table} sortKey="monitors" className="hidden sm:table-cell">
                        Monitors
                      </SortTH>
                      <SortTH table={table} sortKey="updated" className="hidden md:table-cell">
                        Updated
                      </SortTH>
                    </tr>
                  </THead>
                  <TBody>
                    <DataTableRows
                      table={table}
                      colSpan={showInstance ? 5 : 4}
                      row={(p) => (
                        <TR key={rowKey(p)} className="relative">
                          <TD className="max-w-40 sm:max-w-64">
                            {/* Opens the dialog; read-only without uptime:write. */}
                            <button
                              type="button"
                              onClick={() => setEditing(rowKey(p))}
                              className="block max-w-full truncate text-left font-medium after:absolute after:inset-0 hover:underline"
                            >
                              {p.name}
                            </button>
                            <span className="mt-0.5 block truncate text-xs text-muted">{p.title}</span>
                          </TD>
                          {showInstance && (
                            <TD className="max-w-32">
                              <span className="block truncate text-[13px]">{p._instanceName}</span>
                            </TD>
                          )}
                          <TD className="max-w-40 sm:max-w-72">
                            <HostCell page={p} hosts={hostMap} />
                          </TD>
                          <TD className="hidden text-[13px] sm:table-cell">
                            <MonitorsCell page={p} />
                          </TD>
                          <TD className="hidden text-[13px] whitespace-nowrap md:table-cell">
                            <span title={formatDateTime(p.updated_at)}>{formatRelative(p.updated_at)}</span>
                          </TD>
                        </TR>
                      )}
                    />
                  </TBody>
                </Table>
              )}
            </>
          )
        }
      </QueryState>
      {/* Rights and requests of the dialog follow the opened page's instance; a new page picks its own (Runs on). */}
      <InstanceProvider value={opened?._instance ?? null}>
        <StatusPageDialog
          open={adding || opened !== undefined}
          onOpenChange={(o) => {
            if (o) return;
            setEditing(null);
            onAddingChange(false);
          }}
          page={adding ? undefined : opened}
          pages={pages.data ?? []}
          hosts={hosts.data ?? null}
          readOnlyInstance={opened ? readOnlyInstances.has(opened._instance ?? "local") : false}
        />
      </InstanceProvider>
    </>
  );
}
