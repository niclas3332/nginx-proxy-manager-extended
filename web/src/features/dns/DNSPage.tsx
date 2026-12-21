import { Cloud, Globe2, MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import { Switch } from "../../components/ui/switch";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { Tooltip } from "../../components/ui/tooltip";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstancesCell } from "../fleet/FleetGrouping";
import { instanceSetLabel } from "../fleet/notes";
import { answeredInstances, groupByFleet, instanceKeys, instanceNames, instanceTotal, type FleetEntry } from "../fleet/fleetGroup";
import { instancePath, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, useSelection, withData, type Tagged } from "../fleet/lists";
import { deleteDNSRecord, keeperRow, recordOrigin, setDNSRecordProxied, useDNSRecords, useDNSZones, type DNSRecord, type DNSZone } from "./api";
import { DNSCredentialsCard } from "./DNSCredentialsCard";
import { LANAddressesCard } from "./LANAddressesCard";
import { RecordDialog, type ZoneChoice } from "./RecordDialog";

type Row = FleetEntry<DNSRecord>;

const originOptions = [
  { value: "host", label: "Host record (npme)" },
  { value: "npme", label: "Added in npme" },
  { value: "other_npme", label: "Another npme installation" },
  { value: "other", label: "Not from npme" },
  { value: "tunnel", label: "Cloudflare Tunnel" },
];

const proxyOptions = [
  { value: "on", label: "Proxied" },
  { value: "off", label: "DNS only" },
];

/** TTL as people read it; 1 = automatic. */
export function ttlLabel(ttl: number): string {
  if (ttl <= 1) return "Auto";
  if (ttl % 86400 === 0) return `${ttl / 86400} d`;
  if (ttl % 3600 === 0) return `${ttl / 3600} h`;
  if (ttl % 60 === 0) return `${ttl / 60} min`;
  return `${ttl} s`;
}

/** The name without its zone ("www" for www.example.com, "@" for the zone itself). */
export function shortName(r: { name: string; zone_name: string }): string {
  if (r.name === r.zone_name) return "@";
  return r.name.endsWith(`.${r.zone_name}`) ? r.name.slice(0, -r.zone_name.length - 1) : r.name;
}

/** Badge of who made the record; the host record links to its host on the instance that keeps it. */
function OriginBadge({ r }: { r: Tagged<DNSRecord> }) {
  const fleet = useFleetInstances();
  const o = recordOrigin(r);
  if (o === "tunnel")
    return (
      <Tooltip content="Served by a Cloudflare Tunnel: npme never changes or deletes this record.">
        <Badge tone="warn">Cloudflare Tunnel</Badge>
      </Tooltip>
    );
  if (o === "host") {
    const ref: InstanceRef = r._instance;
    const known = ref === null || fleet.find(ref);
    return known ? (
      <Link to={instancePath(ref, `/hosts/${r.host_id}`)} className="relative z-10">
        <Badge tone="accent">Host record</Badge>
      </Link>
    ) : (
      <Badge tone="accent">Host record</Badge>
    );
  }
  if (o === "npme") return <Badge tone="accent">npme</Badge>;
  if (o === "other_npme")
    return (
      <Tooltip content="A host record of another npme installation (or of a host this instance does not have): npme leaves it alone and asks before changing it.">
        <Badge>Other npme</Badge>
      </Tooltip>
    );
  return null;
}

export function DNSPage() {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const showInstance = fleet.isController && selection.value === "all";
  const zonesQ = useDNSZones();
  const recsQ = useDNSRecords();
  const write = can("certs:write", "*");
  const remove = can("certs:delete", "*");

  // A zone several instances reach (a shared credential) is one zone; actions use its first instance.
  const zones: ZoneChoice[] = useMemo(() => {
    const seen = new Map<string, ZoneChoice>();
    for (const part of zonesQ.query.data ?? []) {
      for (const z of part.zones ?? []) {
        if (!seen.has(z.id)) seen.set(z.id, { ...(z as DNSZone), instance: part._instance, instanceName: part._instanceName });
      }
    }
    return [...seen.values()].sort((a, b) => a.name.localeCompare(b.name));
  }, [zonesQ.query.data]);
  const linked = (zonesQ.query.data ?? []).flatMap((p) => (p.credentials ?? []).map((c) => ({ ...c, _instance: p._instance, _instanceName: p._instanceName })));

  const recRows = useMemo(
    () => (recsQ.query.data ?? []).flatMap((p) => (p.records ?? []).map((r) => ({ ...r, _instance: p._instance, _instanceName: p._instanceName }) as Tagged<DNSRecord>)),
    [recsQ.query.data],
  );
  const zoneErrors = (recsQ.query.data ?? []).flatMap((p) => (p.errors ?? []).map((e) => ({ ...e, instanceName: p._instanceName })));
  const of = answeredInstances(recsQ.instances, fleet.localName);
  // a zone several instances reach lists the record once per instance; the row shows (and changes it through) the
  // instance that keeps the record
  const entries = useMemo(() => groupByFleet(recRows, (r) => `${r.zone_id}|${r.id}`, of).map((e) => ({ ...e, row: keeperRow(e.rows) })), [recRows, of]);
  const total = instanceTotal(recRows, of);

  const [editing, setEditing] = useState<Row | "new" | null>(null);
  const [deleting, setDeleting] = useState<Row | null>(null);
  const [proxying, setProxying] = useState<{ row: Row; on: boolean } | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const [problem, setProblem] = useState<ReturnType<typeof toProblem> | null>(null);

  const refOf = (e: Row) => ({ instance: e.row._instance, zone: e.row.zone_id, id: e.row.id });

  const toggleProxy = async (e: Row, on: boolean, confirm: boolean) => {
    setPending(e.key);
    try {
      await setDNSRecordProxied(refOf(e), on, confirm);
      toast({ title: on ? "Proxied through Cloudflare" : "DNS only", description: e.row.name });
    } catch (err) {
      const p = toProblem(err);
      toast({ title: "Not changed", description: [p.detail, p.hint].filter(Boolean).join(" "), tone: "danger" });
    } finally {
      setPending(null);
    }
  };

  const del = async (e: Row, confirm: boolean) => {
    setPending(e.key);
    setProblem(null);
    try {
      await deleteDNSRecord(refOf(e), confirm);
      toast({ title: "DNS record deleted", description: `${e.row.type} ${e.row.name}` });
      setDeleting(null);
    } catch (err) {
      const p = toProblem(err);
      if (confirm) {
        setProblem(p);
        throw err;
      }
      toast({ title: "Not deleted", description: [p.detail, p.hint].filter(Boolean).join(" "), tone: "danger" });
    } finally {
      setPending(null);
    }
  };

  const table = useDataTable(entries, {
    search: (e) => [e.row.name, e.row.content, e.row.type, e.row.zone_name, e.row.comment, instanceNames(e)],
    filters: [
      { key: "type", label: "Type", value: (e) => e.row.type },
      { key: "proxied", label: "Cloudflare proxy", value: (e) => (e.row.proxiable || e.row.proxied ? (e.row.proxied ? "on" : "off") : null), options: proxyOptions, kind: "chips" },
      { key: "origin", label: "Made by", value: (e) => recordOrigin(e.row), options: originOptions, kind: "chips" },
      { key: "zone", label: "Zone", value: (e) => e.row.zone_name },
      ...(showInstance
        ? [{ key: "instance", label: "Instance", value: (e: Row) => instanceKeys(e), labelOf: (k: string) => (k === "local" ? fleet.localName : (fleet.find(k)?.name ?? k)) }]
        : []),
    ],
    sorts: {
      name: (e) => e.row.name,
      type: (e) => e.row.type,
      content: (e) => e.row.content,
      proxied: (e) => (e.row.proxiable || e.row.proxied ? e.row.proxied : null),
      ttl: (e) => e.row.ttl,
      modified: { value: (e) => (e.row.modified_at ? Date.parse(e.row.modified_at) : null), desc: true },
    },
    groups: [
      { key: "zone", label: "Group by zone", value: (e) => e.row.zone_name },
      { key: "type", label: "Group by type", value: (e) => e.row.type },
      { key: "origin", label: "Group by maker", value: (e) => originOptions.find((o) => o.value === recordOrigin(e.row))?.label ?? "" },
      ...(showInstance
        ? [{ key: "instance", label: "Group by instance", value: (e: Row) => ({ key: instanceKeys(e).join(","), name: instanceSetLabel(e.instances.map((i) => i.name), total) }) }]
        : []),
    ],
    initial: { sort: { key: "name", dir: "asc" }, group: "zone" },
    url: true,
  });

  const addButton = write && zones.length > 0 && (
    <Button onClick={() => setEditing("new")}>
      <Plus aria-hidden />
      Add record
    </Button>
  );
  const columns = 6 + (showInstance ? 1 : 0);
  const noLinks = zonesQ.query.isSuccess && linked.length === 0;
  const editRow = editing && editing !== "new" ? editing : null;

  return (
    <>
      <PageHeader
        title="DNS"
        description="The DNS records of your domains at Cloudflare. npme marks the records it creates and changes other records only after you confirm; Cloudflare Tunnel records stay untouched."
        actions={addButton}
      />
      <InstanceBanners instances={recsQ.instances} what="DNS records" />
      <DNSCredentialsCard linked={linked} />
      <LANAddressesCard />
      {zoneErrors.length > 0 && (
        <div role="status" className="mb-4 space-y-1 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
          {zoneErrors.map((e, i) => (
            <p key={i}>
              Records of <span className="font-medium">{e.zone_name}</span>
              {showInstance ? ` (${e.instanceName})` : ""} could not be read: {e.error}
            </p>
          ))}
        </div>
      )}
      {noLinks ? (
        <EmptyState
          icon={<Globe2 />}
          title="No DNS credential is used for DNS management yet"
          description="Switch on a Cloudflare credential above. Its token needs Zone → Zone → Read and Zone → DNS → Edit."
        />
      ) : (
        <QueryState
          query={withData(recsQ.query, entries)}
          empty={
            <EmptyState
              icon={<Cloud />}
              title="No DNS records"
              description="The zones of the linked credentials have no records yet, or the credentials see no zone."
              action={addButton}
            />
          }
        >
          {() => (
            <>
              <DataTableToolbar table={table} label="Search DNS records" placeholder="Search name, content or zone" />
              {table.empty ? (
                <NoMatch table={table} what="DNS records" />
              ) : (
                <Table>
                  <THead>
                    <tr>
                      <SortTH table={table} sortKey="name">Name</SortTH>
                      <SortTH table={table} sortKey="type">Type</SortTH>
                      <SortTH table={table} sortKey="content">Content</SortTH>
                      <SortTH table={table} sortKey="proxied">Proxy</SortTH>
                      <SortTH table={table} sortKey="ttl" className="hidden md:table-cell">TTL</SortTH>
                      {showInstance && <TH className="hidden lg:table-cell">Instance</TH>}
                      <TH>
                        <span className="sr-only">Actions</span>
                      </TH>
                    </tr>
                  </THead>
                  <TBody>
                    <DataTableRows
                      table={table}
                      colSpan={columns}
                      row={(e) => {
                        const r = e.row;
                        const canEdit = r.editable && write;
                        return (
                          <TR key={e.key}>
                            <TD className="max-w-56 sm:max-w-80">
                              <span className="block truncate font-mono text-[13px]" title={r.name}>
                                {shortName(r)}
                                <span className="text-muted">.{r.zone_name}</span>
                              </span>
                              <span className="mt-1 flex flex-wrap gap-1">
                                <OriginBadge r={r} />
                              </span>
                            </TD>
                            <TD>
                              <span className="rounded bg-raised px-1.5 py-0.5 font-mono text-[12px]">{r.type}</span>
                            </TD>
                            <TD className="max-w-48 sm:max-w-72">
                              <span className="block truncate font-mono text-[13px]" title={r.content}>
                                {r.content}
                              </span>
                            </TD>
                            <TD>
                              {r.proxiable || r.proxied ? (
                                <Tooltip content={r.tunnel ? "Cloudflare Tunnel records are not changed" : r.proxied ? "Proxied through Cloudflare" : "DNS only"}>
                                  <span className="inline-flex">
                                    <Switch
                                      checked={r.proxied}
                                      disabled={!canEdit || pending === e.key}
                                      aria-label={`Cloudflare proxy for ${r.name}`}
                                      onCheckedChange={(on) => (r.managed ? toggleProxy(e, on, false) : setProxying({ row: e, on }))}
                                    />
                                  </span>
                                </Tooltip>
                              ) : (
                                <span className="text-xs text-muted">–</span>
                              )}
                            </TD>
                            <TD className="hidden text-[13px] md:table-cell">{ttlLabel(r.ttl)}</TD>
                            {showInstance && (
                              <TD className="hidden max-w-40 lg:table-cell">
                                <InstancesCell entry={e} total={total} />
                              </TD>
                            )}
                            <TD className="w-10 pr-2 text-right">
                              {(canEdit || (r.editable && remove)) && (
                                <DropdownMenu>
                                  <DropdownMenuTrigger asChild>
                                    <Button variant="ghost" size="icon" className="size-8" aria-label={`Actions for ${r.name}`}>
                                      <MoreHorizontal aria-hidden />
                                    </Button>
                                  </DropdownMenuTrigger>
                                  <DropdownMenuContent align="end">
                                    {canEdit && (
                                      <DropdownMenuItem onSelect={() => setEditing(e)}>
                                        <Pencil aria-hidden />
                                        Edit
                                      </DropdownMenuItem>
                                    )}
                                    {r.editable && remove && (
                                      <>
                                        {canEdit && <DropdownMenuSeparator />}
                                        <DropdownMenuItem destructive onSelect={() => (r.managed ? void del(e, false) : setDeleting(e))}>
                                          <Trash2 aria-hidden />
                                          Delete
                                        </DropdownMenuItem>
                                      </>
                                    )}
                                  </DropdownMenuContent>
                                </DropdownMenu>
                              )}
                            </TD>
                          </TR>
                        );
                      }}
                    />
                  </TBody>
                </Table>
              )}
            </>
          )}
        </QueryState>
      )}

      <RecordDialog
        open={editing !== null}
        onOpenChange={(o) => !o && setEditing(null)}
        zones={zones}
        record={editRow ? { ...editRow.row } : undefined}
        defaultZone={zones[0]?.id}
      />
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            setProblem(null);
          }
        }}
        title={`Delete ${deleting?.row.type ?? ""} record "${deleting?.row.name ?? ""}"?`}
        description="npme did not create this record. It is deleted at Cloudflare at once; this cannot be undone."
        confirmLabel="Delete record"
        destructive
        pending={pending !== null && pending === deleting?.key}
        problem={problem}
        onConfirm={() => deleting && del(deleting, true)}
      />
      <ConfirmDialog
        open={proxying !== null}
        onOpenChange={(o) => !o && setProxying(null)}
        title={`${proxying?.on ? "Proxy" : "Stop proxying"} "${proxying?.row.row.name ?? ""}"?`}
        description={
          proxying?.on
            ? "npme did not create this record. Traffic then goes through Cloudflare, and DNS answers Cloudflare's addresses instead of the record's content."
            : "npme did not create this record. DNS then answers the record's content directly, and Cloudflare no longer protects or caches it."
        }
        confirmLabel={proxying?.on ? "Proxy through Cloudflare" : "Switch to DNS only"}
        onConfirm={async () => {
          if (!proxying) return;
          await toggleProxy(proxying.row, proxying.on, true);
          setProxying(null);
        }}
      />
    </>
  );
}
