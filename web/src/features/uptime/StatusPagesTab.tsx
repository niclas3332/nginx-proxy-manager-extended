import { ExternalLink, Gauge, Lock } from "lucide-react";
import { useState } from "react";
import { EmptyState } from "../../components/EmptyState";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { useHosts, type Host } from "../hosts/api";
import { useStatusPages, type StatusPage } from "./api";
import { StatusPageDialog } from "./StatusPageDialog";

/** Public address of a status host: its first domain without wildcard; https when it has a certificate. */
function publicURL(h: Host): string | null {
  const domain = h.domains?.find((d) => !d.includes("*"));
  if (!domain) return null;
  return `${h.certificate_id ? "https" : "http"}://${domain}/`;
}

function HostCell({ page, hosts }: { page: StatusPage; hosts: Map<string, Host> | null }) {
  if (!page.host_id) return <span className="text-[13px] text-muted">Draft — no host</span>;
  const h = hosts?.get(page.host_id);
  const url = h ? publicURL(h) : null;
  if (!h || !url) return <span className="text-[13px] text-muted">{h?.name ?? "Status host"}</span>;
  return (
    <a
      href={url}
      target="_blank"
      rel="noreferrer noopener"
      className="relative z-10 inline-flex max-w-full items-center gap-1 font-mono text-[12.5px] text-accent hover:underline"
    >
      <span className="truncate">{url.replace(/^https?:\/\//, "").replace(/\/$/, "")}</span>
      <ExternalLink className="size-3.5 shrink-0" aria-hidden />
      <span className="sr-only"> (opens in a new tab)</span>
    </a>
  );
}

/**
 * /uptime/status-pages: the public status pages. `adding` opens the create dialog (the page header's button);
 * onAddingChange closes it.
 */
export function StatusPagesTab({ adding, onAddingChange }: { adding: boolean; onAddingChange: (v: boolean) => void }) {
  const can = useCan();
  const canRead = can("uptime:read", "*");
  const write = can("uptime:write", "*");
  const pages = useStatusPages(canRead);
  const hosts = useHosts(can("hosts:read"));
  // id of the opened page; the dialog gets the latest copy from the list.
  const [editing, setEditing] = useState<string | null>(null);
  const hostMap = hosts.data ? new Map(hosts.data.map((h) => [h.id, h])) : null;
  const opened = editing ? pages.data?.find((p) => p.id === editing) : undefined;

  if (!canRead) {
    return (
      <EmptyState icon={<Lock />} title="No access" description="Status pages need the uptime:read permission on all hosts." />
    );
  }

  return (
    <>
      <QueryState
        query={pages}
        empty={
          <EmptyState
            icon={<Gauge />}
            title="No status pages yet"
            description="A status page shows visitors whether your services are up, under your own domain. It lists only the monitors you choose, with a label you pick."
            action={write && <Button onClick={() => onAddingChange(true)}>Add status page</Button>}
          />
        }
      >
        {(list) => (
          <Table>
            <THead>
              <tr>
                <TH>Name</TH>
                <TH>Address</TH>
                <TH className="hidden sm:table-cell">Monitors</TH>
                <TH className="hidden md:table-cell">Updated</TH>
              </tr>
            </THead>
            <TBody>
              {[...list]
                .sort((a, b) => a.name.localeCompare(b.name))
                .map((p) => (
                  <TR key={p.id} className="relative">
                    <TD className="max-w-40 sm:max-w-64">
                      {/* Opens the dialog; read-only without uptime:write. */}
                      <button
                        type="button"
                        onClick={() => setEditing(p.id)}
                        className="block max-w-full truncate text-left font-medium after:absolute after:inset-0 hover:underline"
                      >
                        {p.name}
                      </button>
                      <span className="mt-0.5 block truncate text-xs text-muted">{p.title}</span>
                    </TD>
                    <TD className="max-w-40 sm:max-w-72">
                      <HostCell page={p} hosts={hostMap} />
                    </TD>
                    <TD className="hidden text-[13px] tabular-nums sm:table-cell">{(p.monitors ?? []).length}</TD>
                    <TD className="hidden text-[13px] whitespace-nowrap md:table-cell">
                      <span title={formatDateTime(p.updated_at)}>{formatRelative(p.updated_at)}</span>
                    </TD>
                  </TR>
                ))}
            </TBody>
          </Table>
        )}
      </QueryState>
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
        readOnly={!write}
        canDelete={can("uptime:delete", "*")}
      />
    </>
  );
}
