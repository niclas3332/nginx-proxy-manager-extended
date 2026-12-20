import { ArrowRightLeft, FileKey2, FlaskConical, MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { certificatesQuery, type Certificate } from "../certificates/api";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath } from "../fleet/instance";
import { InstanceGroupSelect, InstanceRows, useGroupedByInstance, useReadOnlyInstances } from "../fleet/listUtil";
import { SharedBadge } from "../fleet/ShareCard";
import { rowKey, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { dnsCredentialsQuery, useDeleteDNSCredential, useDNSProviders, type DNSCredential } from "./api";
import { CheckBadge, CheckSummary, TestCredentialDialog } from "./CredentialCheck";
import { DNSCredentialDialog } from "./DNSCredentialDialog";
import { MoveCertificatesDialog } from "./MoveCertificatesDialog";

function UsedBy({ certs }: { certs: Tagged<Certificate>[] | undefined }) {
  if (!certs) return <span className="text-xs text-muted">–</span>;
  if (certs.length === 0) return <span className="text-xs text-muted">Not used</span>;
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-0.5">
      {certs.map((c) => (
        <Link key={rowKey(c)} to={instancePath(c._instance, `/certificates/${c.id}`)} className="relative z-10 text-[13px] text-accent underline-offset-2 hover:underline">
          {c.name}
        </Link>
      ))}
    </span>
  );
}

/** Names of the stored settings; the values never leave the server. */
function FieldList({ fields }: { fields: string[] }) {
  if (fields.length === 0) return <span className="text-xs text-muted">None</span>;
  return (
    <span className="flex flex-wrap gap-1">
      {fields.map((f) => (
        <span key={f} className="rounded bg-raised px-1.5 py-0.5 font-mono text-[11.5px]">
          {f}
        </span>
      ))}
    </span>
  );
}

type Row = Tagged<DNSCredential>;

/** The cells of a row that depend on the rights; rendered inside the row's InstanceProvider. */
function RowActions({
  credential,
  readOnly,
  canMove,
  onEdit,
  onTest,
  onMove,
  onDelete,
}: {
  credential: DNSCredential;
  readOnly: boolean;
  canMove: boolean;
  onEdit: () => void;
  onTest: () => void;
  onMove: () => void;
  onDelete: () => void;
}) {
  const can = useCan();
  const write = !readOnly && !credential.fleet_managed && can("certs:write", "*");
  const remove = !readOnly && !credential.fleet_managed && can("certs:delete", "*");
  if (!write && !remove) return null;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${credential.name}`}>
          <MoreHorizontal aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {write && (
          <DropdownMenuItem onSelect={onEdit}>
            <Pencil aria-hidden />
            Edit
          </DropdownMenuItem>
        )}
        {write && (
          <DropdownMenuItem onSelect={onTest}>
            <FlaskConical aria-hidden />
            Test
          </DropdownMenuItem>
        )}
        {write && canMove && (
          <DropdownMenuItem onSelect={onMove}>
            <ArrowRightLeft aria-hidden />
            Move certificates…
          </DropdownMenuItem>
        )}
        {remove && (
          <>
            {write && <DropdownMenuSeparator />}
            <DropdownMenuItem destructive onSelect={onDelete}>
              <Trash2 aria-hidden />
              Delete
            </DropdownMenuItem>
          </>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** The name; a button that opens the edit dialog when the caller may write on the row's instance. */
function NameCell({ credential, readOnly, onEdit }: { credential: DNSCredential; readOnly: boolean; onEdit: () => void }) {
  const can = useCan();
  if (!readOnly && !credential.fleet_managed && can("certs:write", "*")) {
    return (
      <button type="button" onClick={onEdit} className="block max-w-full truncate text-left font-medium after:absolute after:inset-0 hover:underline">
        {credential.name}
      </button>
    );
  }
  return <span className="block truncate font-medium">{credential.name}</span>;
}

export function DNSCredentialsPage() {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const { query: creds, instances } = useMergedList({
    op: "list-dns-credentials",
    local: dnsCredentialsQuery,
    pick: (b) => (b as { dns_credentials?: DNSCredential[] | null }).dns_credentials ?? [],
  });
  const { query: certs } = useMergedList({
    op: "list-certificates",
    local: certificatesQuery,
    pick: (b) => (b as { certificates?: Certificate[] | null }).certificates ?? [],
  });
  const providers = useDNSProviders();
  const readOnlyInstances = useReadOnlyInstances(instances);
  const grouped = useGroupedByInstance();
  const showInstance = fleet.isController && selection.value === "all";
  // The dialogs sit outside the row providers, so they get the instance of the credential they act on.
  const [editing, setEditing] = useState<Row | "new" | null>(null);
  const [deleting, setDeleting] = useState<Row | null>(null);
  const [testing, setTesting] = useState<Row | null>(null);
  const [moving, setMoving] = useState<Row | null>(null);
  const del = useDeleteDNSCredential(deleting ? deleting._instance : null);
  // Adding needs the right on this instance or (with another instance involved) on the fleet; the dialog asks where.
  const write = can("certs:write", "*");
  const providerName = (code: string) => providers.data?.find((p) => p.code === code)?.name ?? code;
  const usersOf = (c: Row) => certs.data?.filter((x) => x._instance === c._instance && x.dns_credential_id === c.id);
  // The newest stored version, so the dialog notices a change made elsewhere while it is open.
  const latest = (c: Row) => creds.data?.find((x) => rowKey(x) === rowKey(c)) ?? c;
  const editedCredential = editing === "new" || editing === null ? undefined : latest(editing);
  const movingCredentials = moving ? (creds.data ?? []).filter((x) => x._instance === moving._instance) : [];

  const addButton = write && (
    <Button onClick={() => setEditing("new")}>
      <Plus aria-hidden />
      Add DNS credential
    </Button>
  );
  const deletingUsers = deleting ? usersOf(deleting) : undefined;
  const columns = 5 + (showInstance ? 1 : 0) + 1;

  return (
    <>
      <PageHeader
        title="DNS credentials"
        description="Logins for your DNS provider. With one, npme can get certificates through the DNS challenge: for wildcard domains (*.example.com) and for servers that are not reachable from the internet."
        actions={addButton}
      />
      <InstanceBanners instances={instances} what="DNS credentials" />
      {fleet.isController && (
        <div className="mb-4 flex justify-end">
          <InstanceGroupSelect />
        </div>
      )}
      <QueryState
        query={creds}
        empty={
          <EmptyState
            icon={<FileKey2 />}
            title="No DNS credentials yet"
            description="Add the API login of the company that hosts your domain's DNS. npme stores it encrypted and never shows the values again."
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
                <TH className="hidden sm:table-cell">Provider</TH>
                <TH>Status</TH>
                <TH className="hidden md:table-cell">Settings stored</TH>
                <TH className="hidden sm:table-cell">Used by</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              <InstanceRows
                items={[...list].sort((a, b) => a.name.localeCompare(b.name) || a._instanceName.localeCompare(b._instanceName))}
                grouped={grouped}
                colSpan={columns}
                row={(c) => {
                  const readOnly = readOnlyInstances.has(c._instance ?? "local");
                  const users = usersOf(c);
                  return (
                    <TR key={rowKey(c)} className="relative">
                      <InstanceProvider value={c._instance}>
                        <TD className="max-w-48 sm:max-w-60">
                          <NameCell credential={c} readOnly={readOnly} onEdit={() => setEditing(c)} />
                          <span className="mt-0.5 block truncate text-xs text-muted sm:hidden">{providerName(c.provider)}</span>
                          {c.fleet_managed && <SharedBadge className="mt-1" />}
                        </TD>
                        {showInstance && (
                          <TD className="max-w-28 sm:max-w-40">
                            <span className="block truncate text-[13px]">{c._instanceName}</span>
                          </TD>
                        )}
                        <TD className="hidden sm:table-cell">{providerName(c.provider)}</TD>
                        <TD className="max-w-64">
                          <span className="lg:hidden">
                            <CheckBadge check={c.check} />
                          </span>
                          <span className="hidden lg:block">
                            <CheckSummary check={c.check} />
                          </span>
                        </TD>
                        <TD className="hidden md:table-cell">
                          <FieldList fields={c.fields ?? []} />
                        </TD>
                        <TD className="hidden sm:table-cell">
                          <UsedBy certs={users} />
                        </TD>
                        <TD className="w-10 pr-2 text-right">
                          <RowActions
                            credential={c}
                            readOnly={readOnly}
                            canMove={(users?.length ?? 0) > 0}
                            onEdit={() => setEditing(c)}
                            onTest={() => setTesting(c)}
                            onMove={() => setMoving(c)}
                            onDelete={() => setDeleting(c)}
                          />
                        </TD>
                      </InstanceProvider>
                    </TR>
                  );
                }}
              />
            </TBody>
          </Table>
        )}
      </QueryState>

      <InstanceProvider value={editing === null || editing === "new" ? null : editing._instance}>
        <DNSCredentialDialog open={editing !== null} onOpenChange={(o) => !o && setEditing(null)} credential={editedCredential} pickInstance />
      </InstanceProvider>
      <InstanceProvider value={testing ? testing._instance : null}>
        <TestCredentialDialog credential={testing} onOpenChange={(o) => !o && setTesting(null)} />
      </InstanceProvider>
      <InstanceProvider value={moving ? moving._instance : null}>
        <MoveCertificatesDialog
          credential={moving}
          certs={(moving && usersOf(moving)) || []}
          credentials={movingCredentials}
          providerName={providerName}
          onOpenChange={(o) => !o && setMoving(null)}
        />
      </InstanceProvider>
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete DNS credential "${deleting?.name ?? ""}"?`}
        description={
          deletingUsers && deletingUsers.length > 0
            ? `Used by ${deletingUsers.map((c) => c.name).join(", ")}. Move these certificates to another credential first (Move certificates… in the menu of this row).`
            : `No certificate uses it. The stored values${deleting?._instance ? ` on ${deleting._instanceName}` : ""} are deleted; this cannot be undone.`
        }
        confirmLabel="Delete DNS credential"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync(deleting.id);
          toast({ title: "DNS credential deleted", description: deleting.name });
        }}
      />
    </>
  );
}
