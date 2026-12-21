import { CircleAlert, LoaderCircle, RefreshCw, SearchX, TestTube, Trash2 } from "lucide-react";
import { UsedByHosts } from "../hosts/HostDialog";
import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { ApiError } from "../../api/client";
import { CodeBlock } from "../../components/CodeBlock";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { toast } from "../../components/ui/toast";
import { certState, type Certificate } from "../../lib/certs";
import { cn } from "../../lib/cn";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useInstance, useInstancePath, useListPath } from "../fleet/instance";
import { SharedBadge, SharedNote, ShareCard } from "../fleet/ShareCard";
import { useDNSCredentials } from "../dns-credentials/api";
import { CheckBadge, TestCredentialDialog } from "../dns-credentials/CredentialCheck";
import { DNSCredentialDialog } from "../dns-credentials/DNSCredentialDialog";
import { useHosts, type Host } from "../hosts/api";
import { useCertificate, useDeleteCertificate, useRenewCertificate } from "./api";
import { CertificateForm, type Source } from "./CertificateForm";
import { BackToCertificates, CertStateBadge, SourceLabel } from "./parts";

const day = 24 * 3600 * 1000;

/**
 * Validity period as a bar: issued → expires, with today and (for ACME) the day npme starts renewing,
 * which is when a third of the lifetime is left.
 */
function Lifetime({ cert, now }: { cert: Certificate; now: number }) {
  const from = cert.not_before ? Date.parse(cert.not_before) : NaN;
  const to = cert.not_after ? Date.parse(cert.not_after) : NaN;
  if (Number.isNaN(from) || Number.isNaN(to) || to <= from) return null;
  const span = to - from;
  const pos = (t: number) => `${Math.min(100, Math.max(0, ((t - from) / span) * 100))}%`;
  const renewAt = to - span / 3;
  const s = certState(cert, now);
  const fill = s === "expired" ? "bg-danger" : s === "expiring" ? "bg-warn" : "bg-ok";
  const daysLeft = Math.round((to - now) / day);
  return (
    <div>
      <p className="text-sm">
        {s === "expired" ? (
          <span className="font-medium text-danger">Expired {formatRelative(to, now)}</span>
        ) : (
          <>
            <span className="text-2xl font-semibold tracking-tight tabular-nums">{daysLeft}</span>{" "}
            <span className="text-muted">{daysLeft === 1 ? "day left" : "days left"}</span>
          </>
        )}
      </p>
      <div className="relative mt-3 h-2 rounded-full bg-raised" aria-hidden>
        <div className={cn("absolute inset-y-0 left-0 rounded-full", fill)} style={{ width: pos(now) }} />
        {cert.source === "acme" && <div className="absolute -inset-y-1 w-0.5 rounded bg-ink/60" style={{ left: pos(renewAt) }} />}
      </div>
      <div className="mt-2 flex flex-wrap justify-between gap-x-4 gap-y-1 text-xs text-muted">
        <span>Issued {formatDateTime(from)}</span>
        <span>Expires {formatDateTime(to)}</span>
      </div>
      <p className="mt-2 text-[13px] text-muted">
        {cert.source === "acme"
          ? `npme renews it from ${formatDateTime(renewAt)} (the line on the bar), when a third of its lifetime is left.`
          : "npme does not renew uploaded certificates: upload a new one before this date."}
      </p>
    </div>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-0.5 py-2.5 sm:grid-cols-[11rem_1fr] sm:gap-4">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="min-w-0 text-sm break-words">{children}</dd>
    </div>
  );
}

/** Pending, failed and staging: what is happening and what to do. */
function StatusNotice({ cert, now }: { cert: Certificate; now: number }) {
  const s = certState(cert, now);
  if (s === "pending") {
    return (
      <div role="status" className="flex gap-3 rounded-lg border border-accent/30 bg-accent-soft/60 px-3.5 py-3 text-sm">
        <LoaderCircle className="mt-0.5 size-4 shrink-0 animate-spin text-accent motion-reduce:animate-none" aria-hidden />
        <div>
          <p className="font-medium">Ordering the certificate</p>
          <p className="mt-0.5 text-[13px] text-muted">
            This usually takes under a minute; this page updates by itself.
            {cert.not_after && " Until the new certificate arrives, the current one is served."}
          </p>
        </div>
      </div>
    );
  }
  if (s === "failed") {
    return (
      <div role="alert" className="flex gap-3 rounded-lg border border-danger/30 bg-danger-soft px-3.5 py-3 text-sm">
        <CircleAlert className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
        <div className="min-w-0 flex-1">
          <p className="font-medium">
            The last order failed{cert.failures > 1 ? ` (${cert.failures} times in a row)` : ""}.
          </p>
          <p className="mt-0.5 text-[13px] text-muted">
            {cert.next_attempt_at ? `npme tries again ${formatRelative(cert.next_attempt_at, now)} (${formatDateTime(cert.next_attempt_at)}). ` : ""}
            {cert.not_after && Date.parse(cert.not_after) > now ? "The current certificate is still served. " : ""}
            Fix the cause below, then use Renew now to try at once.
          </p>
          {cert.last_error && <CodeBlock text={cert.last_error} copy className="mt-2 [&_pre]:whitespace-pre-wrap [&_pre]:wrap-anywhere" />}
        </div>
      </div>
    );
  }
  return null;
}

function UsedBy({ hosts }: { hosts: Host[] | undefined }) {
  const path = useInstancePath();
  if (!hosts) return <span className="text-muted">–</span>;
  if (hosts.length === 0) return <span className="text-muted">No host uses it</span>;
  return (
    <span className="flex flex-wrap gap-x-3 gap-y-0.5">
      {hosts.map((h) => (
        <Link key={h.id} to={path(`/hosts/${h.id}`)} className="text-accent underline-offset-2 hover:underline">
          {h.name}
          {h.kind === "admin" && " (admin UI)"}
        </Link>
      ))}
    </span>
  );
}

const challengeText: Record<string, string> = {
  http: "HTTP (file on port 80)",
  dns: "DNS (TXT record)",
};

function Details({ cert, now }: { cert: Certificate; now: number }) {
  const navigate = useNavigate();
  const listPath = useListPath();
  const can = useCan();
  const hosts = useHosts();
  const creds = useDNSCredentials();
  const renew = useRenewCertificate();
  const del = useDeleteCertificate();
  const users = hosts.data?.filter((h) => h.certificate_id === cert.id);
  const usedByAdmin = users?.some((h) => h.kind === "admin");
  // The API refuses changes to the admin host's certificate without settings:write (renewing it is allowed).
  const adminLocked = Boolean(usedByAdmin) && !can("settings:write");
  const usersText = users && users.length > 0 ? users.map((h) => h.name).join(", ") : null;
  const cred = creds.data?.find((c) => c.id === cert.dns_credential_id);
  const inst = useInstance();
  const [fixCred, setFixCred] = useState(false);
  const [testCred, setTestCred] = useState(false);
  const acme = cert.source === "acme";
  const copy = Boolean(cert.fleet_managed);

  const actions = (
    <>
      {acme && !copy && can("certs:write") && (
        <ConfirmDialog
          trigger={
            <Button variant="secondary" disabled={cert.status === "pending"}>
              <RefreshCw aria-hidden />
              Renew now
            </Button>
          }
          title={`Renew "${cert.name}" now?`}
          description={[
            "npme orders a new certificate right away.",
            cert.not_after ? "The current one is served until the new one arrives." : "",
            usersText ? `Used by ${usersText}.` : "",
          ]
            .filter(Boolean)
            .join(" ")}
          confirmLabel="Renew now"
          pending={renew.isPending}
          problem={renew.error ? toProblem(renew.error) : null}
          onOpenChange={(o) => !o && renew.reset()}
          onConfirm={async () => {
            await renew.mutateAsync(cert.id);
            toast({ title: "Renewal started", description: cert.name });
          }}
        />
      )}
      {!copy && can("certs:delete") && (
        <ConfirmDialog
          trigger={
            <Button variant="secondary" className="text-danger" disabled={adminLocked}>
              <Trash2 aria-hidden />
              Delete
            </Button>
          }
          title={`Delete certificate "${cert.name}"?`}
          description={
            usersText
              ? "Hosts still use it. The certificate and its key are deleted; this cannot be undone."
              : users
                ? "No host uses it. The certificate and its key are deleted; this cannot be undone."
                : "If a host uses it, npme refuses the delete. Otherwise the certificate and its key are deleted; this cannot be undone."
          }
          confirmLabel="Delete certificate"
          destructive
          pending={del.isPending}
          problem={del.error ? toProblem(del.error) : null}
          onOpenChange={(o) => !o && del.reset()}
          onConfirm={async () => {
            await del.mutateAsync(cert.id);
            toast({ title: "Certificate deleted", description: cert.name });
            navigate(listPath("/certificates"), { replace: true });
          }}
        >
          {users && <UsedByHosts instance={inst} hosts={users} text="Choose another certificate on these hosts first:" />}
        </ConfirmDialog>
      )}
    </>
  );

  return (
    <div className="space-y-5">
      <PageHeader
        title={cert.name}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <CertStateBadge cert={cert} now={now} />
            {copy && <SharedBadge />}
            <span className="font-mono text-[13px]">{(cert.domains ?? []).join(", ") || "No domains yet"}</span>
          </span>
        }
        actions={actions}
      />

      <StatusNotice cert={cert} now={now} />
      {acme && cert.challenge === "dns" && cred?.check.state === "invalid" && (
        <div role="alert" className="flex gap-3 rounded-lg border border-danger/30 bg-danger-soft px-3.5 py-3 text-sm">
          <CircleAlert className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
          <div className="min-w-0 flex-1">
            <p className="font-medium">
              The DNS credential "{cred.name}" does not work, so this certificate will fail to renew.
            </p>
            <p className="mt-0.5 text-[13px] text-muted">
              {cred.check.checked_at ? `Tested ${formatDateTime(cred.check.checked_at)}. ` : ""}
              Choose a working DNS credential under Edit below, or fix its values here and test it again.
            </p>
            {cred.check.error && <p className="mt-1.5 font-mono text-[12.5px] break-words">{cred.check.error}</p>}
            {can("certs:write") && !cred.fleet_managed && (
              <div className="mt-2 flex flex-wrap gap-2">
                <Button size="sm" variant="secondary" onClick={() => setFixCred(true)}>
                  Fix the values
                </Button>
                <Button size="sm" variant="secondary" onClick={() => setTestCred(true)}>
                  Test again
                </Button>
              </div>
            )}
            <DNSCredentialDialog open={fixCred} onOpenChange={setFixCred} credential={cred} />
            <TestCredentialDialog credential={testCred ? cred : null} onOpenChange={setTestCred} />
          </div>
        </div>
      )}
      {cert.staging && (
        <div className="flex gap-3 rounded-lg border border-warn/30 bg-warn-soft px-3.5 py-3 text-sm">
          <TestTube className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
          <p>
            <span className="font-medium">Test certificate.</span>{" "}
            <span className="text-muted">Browsers do not trust it and show a warning. Turn off test mode below to get a real certificate.</span>
          </p>
        </div>
      )}

      <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
        <Card>
          <CardHeader title="Validity" />
          <CardContent>
            {cert.not_after ? <Lifetime cert={cert} now={now} /> : <p className="text-sm text-muted">No certificate has been issued yet.</p>}
          </CardContent>
        </Card>
        <Card>
          <CardHeader title="Details" />
          <CardContent className="py-1">
            <dl className="divide-y divide-line">
              <Row label="Source">
                <SourceLabel cert={cert} />
              </Row>
              <Row label="Issuer">{cert.issuer || <span className="text-muted">–</span>}</Row>
              {acme && <Row label="Challenge">{challengeText[cert.challenge ?? ""] ?? cert.challenge ?? "–"}</Row>}
              {acme && cert.challenge === "dns" && (
                <Row label="DNS credential">
                  {cred ? (
                    <span className="inline-flex flex-wrap items-center gap-2">
                      <Link to={listPath("/dns-credentials")} className="text-accent underline-offset-2 hover:underline">
                        {cred.name}
                      </Link>
                      <CheckBadge check={cred.check} />
                    </span>
                  ) : (
                    <span className="text-muted">{cert.dns_credential_id || "–"}</span>
                  )}
                </Row>
              )}
              {acme && <Row label="Email">{cert.email || <span className="text-muted">None</span>}</Row>}
              <Row label="Key type">
                <span className="font-mono text-[13px]">{cert.key_type || "–"}</span>
              </Row>
              <Row label="Used by">
                <UsedBy hosts={users} />
              </Row>
              <Row label="Created">{formatDateTime(cert.created_at)}</Row>
            </dl>
          </CardContent>
        </Card>
      </div>

      {copy && <SharedNote />}
      {!copy && can("certs:write") && (
        <section className="space-y-3 pt-2">
          <div>
            <h2 className="text-[15px] font-semibold">Edit</h2>
            {usedByAdmin && (
              <p className="mt-0.5 text-[13px] text-muted">
                {adminLocked
                  ? "The admin UI host uses this certificate. Changing or deleting it needs the settings:write permission, which you do not have."
                  : "The admin UI host uses this certificate, so changing it also needs the settings:write permission."}
              </p>
            )}
          </div>
          <CertificateForm
            key={cert.id}
            source={cert.source as Source}
            cert={cert}
            cancel={null}
            readOnly={adminLocked}
            onSaved={(c) => {
              toast({ title: "Certificate saved", description: c.name });
            }}
          />
        </section>
      )}

      {!copy && <ShareCard kind="certificate" id={cert.id} />}
    </div>
  );
}

/** /certificates/:id: state, validity, details, renew, delete and the edit form. Polls while an order runs. */
export function CertificateDetailPage() {
  const { id = "" } = useParams();
  const listPath = useListPath();
  const cert = useCertificate(id);
  if (cert.error instanceof ApiError && cert.error.status === 404) {
    return (
      <>
        <BackToCertificates />
        <EmptyState
          icon={<SearchX />}
          title="Certificate not found"
          description="It may have been deleted. The certificates page shows all certificates."
          action={
            <Button asChild variant="secondary">
              <Link to={listPath("/certificates")}>Back to certificates</Link>
            </Button>
          }
        />
      </>
    );
  }
  return (
    <div className="max-w-5xl">
      <BackToCertificates />
      <QueryState query={cert}>{(c) => <Details cert={c} now={cert.dataUpdatedAt} />}</QueryState>
    </div>
  );
}
