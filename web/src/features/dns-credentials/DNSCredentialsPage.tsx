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
import { useCertificateList, type Certificate } from "../certificates/api";
import { useDeleteDNSCredential, useDNSCredentials, useDNSProviders, type DNSCredential } from "./api";
import { CheckBadge, CheckSummary, TestCredentialDialog } from "./CredentialCheck";
import { DNSCredentialDialog } from "./DNSCredentialDialog";
import { MoveCertificatesDialog } from "./MoveCertificatesDialog";

function UsedBy({ certs }: { certs: Certificate[] | undefined }) {
  if (!certs) return <span className="text-xs text-muted">–</span>;
  if (certs.length === 0) return <span className="text-xs text-muted">Not used</span>;
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-0.5">
      {certs.map((c) => (
        <Link key={c.id} to={`/certificates/${c.id}`} className="relative z-10 text-[13px] text-accent underline-offset-2 hover:underline">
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

export function DNSCredentialsPage() {
  const can = useCan();
  const creds = useDNSCredentials();
  const providers = useDNSProviders();
  const certs = useCertificateList();
  const del = useDeleteDNSCredential();
  const [editing, setEditing] = useState<DNSCredential | "new" | null>(null);
  const [deleting, setDeleting] = useState<DNSCredential | null>(null);
  const [testing, setTesting] = useState<DNSCredential | null>(null);
  const [moving, setMoving] = useState<DNSCredential | null>(null);
  const write = can("certs:write", "*");
  const remove = can("certs:delete", "*");
  const providerName = (code: string) => providers.data?.find((p) => p.code === code)?.name ?? code;
  const usersOf = (id: string) => certs.data?.filter((c) => c.dns_credential_id === id);
  // The newest stored version, so the dialog notices a change made elsewhere while it is open.
  const editedCredential = editing === "new" || editing === null ? undefined : (creds.data?.find((c) => c.id === editing.id) ?? editing);

  const addButton = write && (
    <Button onClick={() => setEditing("new")}>
      <Plus aria-hidden />
      Add DNS credential
    </Button>
  );
  const deletingUsers = deleting ? usersOf(deleting.id) : undefined;

  return (
    <>
      <PageHeader
        title="DNS credentials"
        description="Logins for your DNS provider. With one, npme can get certificates through the DNS challenge: for wildcard domains (*.example.com) and for servers that are not reachable from the internet."
        actions={addButton}
      />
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
              {[...list]
                .sort((a, b) => a.name.localeCompare(b.name))
                .map((c) => (
                  <TR key={c.id} className="relative">
                    <TD className="max-w-48 sm:max-w-60">
                      {write ? (
                        <button
                          type="button"
                          onClick={() => setEditing(c)}
                          className="block max-w-full truncate text-left font-medium after:absolute after:inset-0 hover:underline"
                        >
                          {c.name}
                        </button>
                      ) : (
                        <span className="block truncate font-medium">{c.name}</span>
                      )}
                      <span className="mt-0.5 block truncate text-xs text-muted sm:hidden">{providerName(c.provider)}</span>
                    </TD>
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
                      <UsedBy certs={usersOf(c.id)} />
                    </TD>
                    <TD className="w-10 pr-2 text-right">
                      {(write || remove) && (
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${c.name}`}>
                              <MoreHorizontal aria-hidden />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            {write && (
                              <DropdownMenuItem onSelect={() => setEditing(c)}>
                                <Pencil aria-hidden />
                                Edit
                              </DropdownMenuItem>
                            )}
                            {write && (
                              <DropdownMenuItem onSelect={() => setTesting(c)}>
                                <FlaskConical aria-hidden />
                                Test
                              </DropdownMenuItem>
                            )}
                            {write && (usersOf(c.id)?.length ?? 0) > 0 && (
                              <DropdownMenuItem onSelect={() => setMoving(c)}>
                                <ArrowRightLeft aria-hidden />
                                Move certificates…
                              </DropdownMenuItem>
                            )}
                            {remove && (
                              <>
                                {write && <DropdownMenuSeparator />}
                                <DropdownMenuItem destructive onSelect={() => setDeleting(c)}>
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
                ))}
            </TBody>
          </Table>
        )}
      </QueryState>

      <DNSCredentialDialog
        open={editing !== null}
        onOpenChange={(o) => !o && setEditing(null)}
        credential={editedCredential}
      />
      <TestCredentialDialog credential={testing} onOpenChange={(o) => !o && setTesting(null)} />
      <MoveCertificatesDialog
        credential={moving}
        certs={(moving && usersOf(moving.id)) || []}
        credentials={creds.data ?? []}
        providerName={providerName}
        onOpenChange={(o) => !o && setMoving(null)}
      />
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
            : "No certificate uses it. The stored values are deleted; this cannot be undone."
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
