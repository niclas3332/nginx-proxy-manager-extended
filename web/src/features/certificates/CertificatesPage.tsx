import { MoreHorizontal, ShieldCheck, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { certState, type Certificate } from "../../lib/certs";
import { cn } from "../../lib/cn";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { dnsCredentialsQuery, type DNSCredential } from "../dns-credentials/api";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath, useSelection } from "../fleet/instance";
import { InstanceGroupSelect, InstanceRows, useGroupedByInstance, useReadOnlyInstances } from "../fleet/listUtil";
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
  const grouped = useGroupedByInstance();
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

  return (
    <>
      <PageHeader
        title="Certificates"
        description="HTTPS certificates for your hosts. npme orders Let's Encrypt certificates and renews them about 30 days before they expire."
        actions={addButton}
      />
      <InstanceBanners instances={instances} what="certificates" />
      {fleet.isController && (
        <div className="mb-4 flex justify-end">
          <InstanceGroupSelect />
        </div>
      )}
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
        {(list) => (
          <Table>
            <THead>
              <tr>
                <TH>Name</TH>
                {showInstance && <TH>Instance</TH>}
                <TH>State</TH>
                <TH className="hidden md:table-cell">Source</TH>
                <TH className="hidden lg:table-cell">Issuer</TH>
                <TH className="hidden sm:table-cell">Expires</TH>
                <TH className="hidden xl:table-cell">Last error</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              <InstanceRows
                items={[...list].sort(
                  (a, b) =>
                    order[certState(a, now)] - order[certState(b, now)] ||
                    a.name.localeCompare(b.name) ||
                    a._instanceName.localeCompare(b._instanceName),
                )}
                grouped={grouped}
                colSpan={columns}
                row={(c) => (
                  <TR key={rowKey(c)} className="relative">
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
                        <span className="block truncate text-[13px]">{c._instanceName}</span>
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
                      <InstanceProvider value={c._instance}>
                        <RowMenu cert={c} readOnly={readOnlyInstances.has(c._instance ?? "local")} deletable={unused(c)} onDelete={() => setDeleting(c)} />
                      </InstanceProvider>
                    </TD>
                  </TR>
                )}
              />
            </TBody>
          </Table>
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
