import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { toast } from "../../components/ui/toast";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useInstance } from "../fleet/instance";
import { oidcErrorText, useBeginOidcLink, useDeleteOidcLink, useOidcInfo, useOidcLinks, type OidcLink } from "./oidc";

function issuerHost(issuer: string): string {
  try {
    return new URL(issuer).host;
  } catch {
    return issuer;
  }
}

function DeleteLink({ link, name }: { link: OidcLink; name: string }) {
  const del = useDeleteOidcLink(useInstance());
  return (
    <ConfirmDialog
      trigger={
        <Button variant="secondary" size="sm">
          Delete
        </Button>
      }
      title={`Unlink "${link.label}"?`}
      description={`You can no longer sign in with this ${name} account. Your password and passkeys keep working.`}
      confirmLabel="Unlink"
      destructive
      onConfirm={() => del.mutateAsync(link.id).then(() => toast({ title: "Account unlinked" }))}
      pending={del.isPending}
      problem={del.error ? toProblem(del.error) : null}
    />
  );
}

/**
 * "Single sign-on" section of the Account page: linked identities and the link button. Another instance (through the
 * controller): the list with Delete; linking runs through that instance's admin domain (the provider redirects there).
 */
export function OidcLinks() {
  const inst = useInstance();
  const info = useOidcInfo(inst);
  const links = useOidcLinks(inst);
  const begin = useBeginOidcLink();
  const [params, setParams] = useSearchParams();
  const name = info.data?.display_name || "Single sign-on";
  const linked = params.get("oidc") === "linked";
  const errorParam = params.get("oidc_error");
  // Read once at mount and shown from state, so the code can leave the URL (a reload must not show the old error again).
  const [error] = useState(errorParam);

  // The callback returns here with ?oidc=linked; show the toast once and clean the URL.
  useEffect(() => {
    if (!linked) return;
    toast({ title: "Account linked", description: "You can now sign in with it on the login page." });
    const next = new URLSearchParams(params);
    next.delete("oidc");
    setParams(next, { replace: true });
  }, [linked, params, setParams]);

  useEffect(() => {
    if (!errorParam) return;
    const next = new URLSearchParams(params);
    next.delete("oidc_error");
    setParams(next, { replace: true });
  }, [errorParam, params, setParams]);

  const list = links.data ?? [];
  if (!info.data) return null;
  return (
    <Card>
      <CardHeader title="Single sign-on" description={`Sign in with your ${name} account instead of a password. Link it here first.`} />
      <CardContent className="space-y-5">
        {error && (
          <p role="alert" className="rounded-lg border border-danger/30 bg-danger-soft px-3.5 py-2.5 text-sm">
            {oidcErrorText(error, name)}
          </p>
        )}
        <ProblemAlert problem={links.error ? toProblem(links.error) : null} />
        {list.length > 0 && (
          <ul className="divide-y divide-line rounded-lg border border-line">
            {list.map((l) => (
              <li key={l.id} className="flex flex-wrap items-center justify-between gap-3 px-3 py-2.5">
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium">{l.label}</p>
                  <p className="text-xs text-muted">
                    {issuerHost(l.issuer)} · linked {formatDateTime(l.created_at)} ·{" "}
                    {l.last_login_at ? `last sign-in ${formatDateTime(l.last_login_at)}` : "never used to sign in"}
                  </p>
                </div>
                <DeleteLink link={l} name={name} />
              </li>
            ))}
          </ul>
        )}
        {links.data && list.length === 0 && <p className="text-sm text-muted">No account linked yet.</p>}
        {inst !== null ? (
          <p className="text-sm text-muted">Link an account in the instance&apos;s own UI: the provider sends the sign-in back to its admin domain.</p>
        ) : info.data.available ? (
          <div className="space-y-2">
            <ProblemAlert problem={begin.error ? toProblem(begin.error) : null} />
            <Button variant="secondary" pending={begin.isPending} onClick={() => begin.mutate()}>
              Link {name}
            </Button>
          </div>
        ) : (
          <p className="text-sm text-muted">Open npme through its admin domain to link. Single sign-on also has to be turned on in Settings.</p>
        )}
      </CardContent>
    </Card>
  );
}
