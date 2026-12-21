import { MoreHorizontal, ShieldCheck, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { Link } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { domainGroup, otherGroup } from "../../lib/domainGroup";
import { toast } from "../../components/ui/toast";
import { certState, type Certificate } from "../../lib/certs";
import { cn } from "../../lib/cn";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { dnsCredentialsQuery, type DNSCredential } from "../dns-credentials/api";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath, invalidateFor, useSelection } from "../fleet/instance";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { instanceNames, instancesLabel } from "../fleet/fleetGroup";
import { InstancesCell, PerInstanceToggle, useFleetGrouping, type FleetEntry } from "../fleet/FleetGrouping";
import { InstanceChooserButton, useInstanceSkip } from "../fleet/InstanceChooser";
import { rowKey, useFleetInstances, useMergedList, type Tagged } from "../fleet/lists";
import { NewOnInstanceButton } from "../fleet/RunsOn";
import { SharedBadge } from "../fleet/ShareCard";
import { hostsQuery, type Host } from "../hosts/api";
import { certificatesQuery, useDeleteCertificate } from "./api";
import { CertStateBadge, SourceLabel } from "./parts";

type Row = Tagged<Certificate>;

/** Problems first (failed, expired, expiring), then pending, then valid; by name within a group. */
const order = { failed: 0, expired: 1, expiring: 2, pending: 3, valid: 4 };

function Domains({ domains }: { domains: string[] }) {
  const shown = domains.slice(0, 2);
  return (
    <span className="block truncate font-mono text-[12px] text-muted">
      {shown.join(", ") || "No domains yet"}
      {domains.length > shown.length && ` +${domains.length - shown.length}`}
    </span>
  );
}

function Expires({ cert, now }: { cert: Certificate; now: number }) {
  if (!cert.not_after) return <span className="text-xs text-muted">Not issued yet</span>;
  const s = certState(cert, now);
  return (
    <span className="block">
      <span className={cn("block text-[13px]", (s === "expired" || s === "expiring") && "font-medium", s === "expired" ? "text-danger" : s === "expiring" && "text-warn")}>
        {formatRelative(cert.not_after, now)}
      </span>
      <span className="block text-xs text-muted">{formatDateTime(cert.not_after)}</span>
    </span>
  );
}

/** Delete menu of a row; reads the rights of the row's instance (it sits inside its InstanceProvider). */
function RowMenu({ cert, readOnly, deletable, onDelete }: { cert: Certificate; readOnly: boolean; deletable: boolean; onDelete: () => void }) {
  const can = useCan();
  if (readOnly || !deletable || cert.fleet_managed || !can("certs:delete")) return null;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${cert.name}`}>
          <MoreHorizontal aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem destructive onSelect={onDelete}>
          <Trash2 aria-hidden />
          Delete
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

const stateOptions = [
  { value: "failed", label: "Failed" },
  { value: "expired", label: "Expired" },
  { value: "expiring", label: "Expiring" },
  { value: "pending", label: "Pending" },
  { value: "valid", label: "Valid" },
];
const stateRank = (label: string) => stateOptions.findIndex((o) => o.label === label);

const sourceOptions = [
  { value: "acme", label: "Let's Encrypt" },
  { value: "acme-test", label: "Let's Encrypt (test)" },
  { value: "upload", label: "Uploaded" },
];

/** Same certificate on several instances (shared by the fleet): same name, source, domains and expiry. */
const certKey = (c: Certificate) => `${c.name}|${c.source}|${[...(c.domains ?? [])].sort().join(",")}|${c.not_after ?? ""}`;

/** Delete of a certificate several instances hold: the instances where no host uses it can be chosen. */
function DeleteOnInstances({ e, unused, readOnly }: { e: FleetEntry<Certificate>; unused: (c: Row) => boolean; readOnly: Set<string> }) {
  const skip = useInstanceSkip("certs:delete", readOnly);
  return (
    <InstanceChooserButton
      label="Delete"
      ariaLabel={`Delete certificate ${e.row.name}`}
      title={`Delete certificate "${e.row.name}"`}
      description="The certificate and its key are deleted on the chosen instances; this cannot be undone. Instances where a host uses it are not offered."
      actionLabel="Delete"
      destructive
      targets={e.rows.map((r) => ({ ref: r._instance, name: r._instanceName, row: r, skip: unused(r) ? skip(r._instance) : "a host uses it" }))}
      run={async (row, client) => {
        unwrap(await client.DELETE("/api/v1/certificates/{id}", { params: { path: { id: row.id } } }));
      }}
      onFinished={() => {
        for (const r of e.rows) void invalidateFor(r._instance, qk.certificates);
      }}
    />
  );
}

export function CertificatesPage() {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const { query: certs, instances } = useMergedList({
    op: "list-certificates",
    local: certificatesQuery,
    pick: (b) => (b as { certificates?: Certificate[] | null }).certificates ?? [],
  });
  const { query: hosts } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
  });
  const { query: creds } = useMergedList({
    op: "list-dns-credentials",
    local: dnsCredentialsQuery,
    pick: (b) => (b as { dns_credentials?: DNSCredential[] | null }).dns_credentials ?? [],
  });
  const readOnlyInstances = useReadOnlyInstances(instances);
  const showInstance = fleet.isController && selection.value === "all";
  // The dialog sits outside the row providers, so it gets the instance of the certificate it deletes.
  const [deleting, setDeleting] = useState<Row | null>(null);
  const del = useDeleteCertificate(deleting ? deleting._instance : null);
  const now = certs.dataUpdatedAt;
  // Hints that need the host and credential lists (of the same instance); while they load (or without permission) nothing is shown.
  const unused = (c: Row) => hosts.data !== undefined && !hosts.data.some((h) => h._instance === c._instance && h.certificate_id === c.id);
  const badLogin = (c: Row) =>
    c.source === "acme" && c.challenge === "dns"
      ? creds.data?.find((d) => d._instance === c._instance && d.id === c.dns_credential_id && d.check.state === "invalid")
      : undefined;
  const addButton = can("certs:write") && <NewOnInstanceButton to="/certificates/new" label="Add certificate" />;
  const columns = 5 + (showInstance ? 1 : 0) + 1;
  // By name first, so rows of the same state (the default sort) stay in name order.
  const byName = useMemo(() => (certs.data ? [...certs.data].sort((a, b) => a.name.localeCompare(b.name) || a._instanceName.localeCompare(b._instanceName)) : undefined), [certs.data]);
  const g = useFleetGrouping(byName, certKey, instances);
  const table = useDataTable(g.entries, {
    search: (e) => [e.row.name, e.row.domains ?? [], e.row.issuer, e.row.last_error, instanceNames(e)],
    filters: [
      { key: "state", label: "State", value: (e) => certState(e.row, now), options: stateOptions, kind: "chips" },
      { key: "source", label: "Source", value: (e) => (e.row.source === "acme" ? (e.row.staging ? "acme-test" : "acme") : "upload"), options: sourceOptions },
      { key: "use", label: "Use", value: (e) => (e.rows.some(unused) ? "unused" : hosts.data ? "used" : null), options: [{ value: "used", label: "Used by a host" }, { value: "unused", label: "Not used" }] },
      ...(showInstance ? [g.instanceFilter] : []),
    ],
    sorts: {
      name: (e) => e.row.name,
      instance: (e) => (e.all ? "" : instancesLabel(e, g.total)),
      state: (e) => order[certState(e.row, now)],
      source: (e) => (e.row.source === "acme" ? "Let's Encrypt" : "Uploaded"),
      issuer: (e) => e.row.issuer,
      expires: (e) => (e.row.not_after ? Date.parse(e.row.not_after) : null),
    },
    groups: [
      { key: "state", label: "Group by state", value: (e) => stateOptions.find((o) => o.value === certState(e.row, now))?.label ?? "", compare: (a, b) => stateRank(a.name) - stateRank(b.name) },
      { key: "domain", label: "Group by domain", value: (e) => domainGroup(e.row.domains?.[0] ?? "", "domain") ?? otherGroup, last: [otherGroup] },
      ...(showInstance ? [g.instanceGroup] : []),
    ],
    initial: { sort: { key: "state", dir: "asc" } },
    url: true,
  });

  return (
    <>
      <PageHeader
        title="Certificates"
        description="HTTPS certificates for your hosts. npme orders Let's Encrypt certificates and renews them about 30 days before they expire."
        actions={addButton}
      />
      <InstanceBanners instances={instances} what="certificates" />
      <QueryState
        query={certs}
        empty={
          <EmptyState
            icon={<ShieldCheck />}
            title="No certificates yet"
            description="A certificate lets a host answer over HTTPS. Get a free one from Let's Encrypt or upload your own."
            action={addButton}
          />
        }
      >
        {() => (
          <>
          <DataTableToolbar table={table} label="Search certificates" placeholder="Search name, domain, issuer or error">
            {showInstance && <PerInstanceToggle grouping={g} />}
          </DataTableToolbar>
          {table.empty ? <NoMatch table={table} what="certificates" /> : (
          <Table>
            <THead>
              <tr>
                <SortTH table={table} sortKey="name">Name</SortTH>
                {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
                <SortTH table={table} sortKey="state">State</SortTH>
                <SortTH table={table} sortKey="source" className="hidden md:table-cell">Source</SortTH>
                <SortTH table={table} sortKey="issuer" className="hidden lg:table-cell">Issuer</SortTH>
                <SortTH table={table} sortKey="expires" className="hidden sm:table-cell">Expires</SortTH>
                <TH className="hidden xl:table-cell">Last error</TH>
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
                  const c = e.row;
                  return (
                  <TR key={e.rows.length === 1 ? rowKey(c) : `group:${e.key}`} className="relative">
                    <TD className="max-w-44 sm:max-w-64">
                      <Link to={instancePath(c._instance, `/certificates/${c.id}`)} className="block truncate font-medium after:absolute after:inset-0 hover:underline">
                        {c.name}
                      </Link>
                      <Domains domains={c.domains ?? []} />
                      {c.fleet_managed && (
                        <InstanceProvider value={c._instance}>
                          <SharedBadge className="mt-1" />
                        </InstanceProvider>
                      )}
                      {c.last_error && (
                        <span className="mt-0.5 block truncate text-xs text-danger xl:hidden" title={c.last_error}>
                          {c.last_error}
                        </span>
                      )}
                    </TD>
                    {showInstance && (
                      <TD className="max-w-28 sm:max-w-40">
                        <InstancesCell entry={e} total={g.total} href={(ref) => instancePath(ref, `/certificates/${e.rows.find((r) => r._instance === ref)?.id ?? c.id}`)} />
                      </TD>
                    )}
                    <TD>
                      <span className="flex flex-wrap items-center gap-1">
                        <CertStateBadge cert={c} now={now} />
                        {badLogin(c) && (
                          <Badge tone="danger" title={`The DNS credential "${badLogin(c)?.name}" does not work: this certificate cannot be renewed.`}>
                            DNS login invalid
                          </Badge>
                        )}
                        {unused(c) && (
                          <Badge tone="neutral" title="No host uses this certificate. You can delete it.">
                            Not used
                          </Badge>
                        )}
                        {c.staging && (
                          <Badge tone="warn" className="md:hidden" title="Test certificate: browsers show a warning">
                            Test
                          </Badge>
                        )}
                      </span>
                      {c.not_after && <span className="mt-1 block text-xs text-muted sm:hidden">{formatRelative(c.not_after, now)}</span>}
                    </TD>
                    <TD className="hidden text-[13px] md:table-cell">
                      <SourceLabel cert={c} />
                    </TD>
                    <TD className="hidden max-w-44 truncate text-[13px] text-muted lg:table-cell">{c.issuer || "–"}</TD>
                    <TD className="hidden sm:table-cell">
                      <Expires cert={c} now={now} />
                    </TD>
                    <TD className="hidden max-w-64 xl:table-cell">
                      {c.last_error ? (
                        <span className="line-clamp-2 text-[13px] break-words text-danger" title={c.last_error}>
                          {c.last_error}
                        </span>
                      ) : (
                        <span className="text-xs text-muted">–</span>
                      )}
                    </TD>
                    <TD className="w-10 pr-2 text-right">
                      {e.rows.length === 1 ? (
                        <InstanceProvider value={c._instance}>
                          <RowMenu cert={c} readOnly={readOnlyInstances.has(c._instance ?? "local")} deletable={unused(c)} onDelete={() => setDeleting(c)} />
                        </InstanceProvider>
                      ) : (
                        can("certs:delete", "*") &&
                        e.rows.some(unused) &&
                        !c.fleet_managed && <DeleteOnInstances e={e} unused={unused} readOnly={readOnlyInstances} />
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
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete certificate "${deleting?.name ?? ""}"?`}
        description={`No host uses it. The certificate and its key are deleted${deleting?._instance ? ` on ${deleting._instanceName}` : ""}; this cannot be undone.`}
        confirmLabel="Delete certificate"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync(deleting.id);
          toast({ title: "Certificate deleted", description: deleting.name });
        }}
      />
    </>
  );
}
