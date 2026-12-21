import { Link } from "react-router";
import { DataTable, type Column } from "../../components/ui/data-table";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format";
import { instancePath, type InstanceRef } from "../fleet/instance";
import type { Tagged } from "../fleet/lists";
import type { RulesView } from "./api";

type Row = NonNullable<RulesView["honeypots"]>[number] & { _instance: InstanceRef; _instanceName: string };

function columns(showInstance: boolean): Column<Row>[] {
  const out: Column<Row>[] = [
    {
      key: "domain",
      header: "Honeypot",
      sort: (h) => h.domains?.[0] ?? h.host_id,
      className: "max-w-72",
      cell: (h) => {
        const domains = h.domains ?? [];
        return (
          <>
            <Link to={instancePath(h._instance, `/hosts/${h.host_id}`)} className="block truncate font-mono text-[13px] hover:underline" title={domains.join(", ")}>
              {domains[0] ?? h.host_id}
            </Link>
            {domains.length > 1 && <span className="text-xs text-muted">+{domains.length - 1} more</span>}
          </>
        );
      },
    },
  ];
  if (showInstance) out.push({ key: "instance", header: "Instance", sort: (h) => h._instanceName, className: "max-w-32 truncate text-[13px]", cell: (h) => h._instanceName });
  out.push(
    { key: "hits", header: "Hits", sort: { value: (h) => h.hits_24h, desc: true }, className: "text-right text-[13px] tabular-nums", cell: (h) => formatNumber(h.hits_24h) },
    {
      key: "last",
      header: "Last hit",
      sort: { value: (h) => h.last_hit_at || null, desc: true },
      className: "text-[13px]",
      cell: (h) => (h.last_hit_at ? <span title={formatDateTime(h.last_hit_at)}>{formatRelative(h.last_hit_at)}</span> : <span className="text-muted">None since start</span>),
    },
    {
      key: "would",
      header: <span title="Requests from addresses that are never blocked (counted once per address and hour): only logged.">Would have banned</span>,
      sort: { value: (h) => h.would_ban_24h, desc: true },
      className: "text-right text-[13px] tabular-nums",
      cell: (h) => formatNumber(h.would_ban_24h),
    },
  );
  return out;
}

/** The honeypot hosts of the rule card "Honeypot hosts": domains, hits, last hit and "would have banned" per host. */
export function HoneypotList({ views, showInstance }: { views: Tagged<RulesView>[]; showInstance: boolean }) {
  const rows: Row[] = views.flatMap((v) => (v.honeypots ?? []).map((h) => ({ ...h, _instance: v._instance, _instanceName: v._instanceName })));
  if (rows.length === 0) {
    return <p className="text-[13px] text-muted">No honeypot host yet. Create one under Hosts with the kind Honeypot.</p>;
  }
  return (
    <DataTable
      rows={rows}
      rowKey={(h) => `${h._instance ?? "local"}:${h.host_id}`}
      columns={columns(showInstance)}
      search={(h) => [...(h.domains ?? []), showInstance ? h._instanceName : null]}
      filters={showInstance ? [{ key: "instance", label: "Instance", value: (h) => h._instanceName }] : []}
      groups={showInstance ? [{ key: "instance", label: "Group by instance", value: (h) => ({ key: h._instance ?? "local", name: h._instanceName }) }] : []}
      initial={{ sort: { key: "hits", dir: "desc" } }}
      label="Search honeypots"
      placeholder="Search domain"
      what="honeypots"
    />
  );
}
