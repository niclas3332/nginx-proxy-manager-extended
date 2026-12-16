import { Plus, ShieldCheck } from "lucide-react";
import { Link } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { certState, type Certificate } from "../../lib/certs";
import { cn } from "../../lib/cn";
import { formatDateTime, formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { useCertificateList } from "./api";
import { CertStateBadge, SourceLabel } from "./parts";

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

export function CertificatesPage() {
  const can = useCan();
  const certs = useCertificateList();
  const now = certs.dataUpdatedAt;
  const addButton = can("certs:write") && (
    <Button asChild>
      <Link to="/certificates/new">
        <Plus aria-hidden />
        Add certificate
      </Link>
    </Button>
  );

  return (
    <>
      <PageHeader
        title="Certificates"
        description="HTTPS certificates for your hosts. npme orders Let's Encrypt certificates and renews them about 30 days before they expire."
        actions={addButton}
      />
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
                <TH>State</TH>
                <TH className="hidden md:table-cell">Source</TH>
                <TH className="hidden lg:table-cell">Issuer</TH>
                <TH className="hidden sm:table-cell">Expires</TH>
                <TH className="hidden xl:table-cell">Last error</TH>
              </tr>
            </THead>
            <TBody>
              {[...list]
                .sort((a, b) => order[certState(a, now)] - order[certState(b, now)] || a.name.localeCompare(b.name))
                .map((c) => (
                  <TR key={c.id} className="relative">
                    <TD className="max-w-44 sm:max-w-64">
                      <Link to={`/certificates/${c.id}`} className="block truncate font-medium after:absolute after:inset-0 hover:underline">
                        {c.name}
                      </Link>
                      <Domains domains={c.domains ?? []} />
                      {c.last_error && (
                        <span className="mt-0.5 block truncate text-xs text-danger xl:hidden" title={c.last_error}>
                          {c.last_error}
                        </span>
                      )}
                    </TD>
                    <TD>
                      <span className="flex flex-wrap items-center gap-1">
                        <CertStateBadge cert={c} now={now} />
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
                  </TR>
                ))}
            </TBody>
          </Table>
        )}
      </QueryState>
    </>
  );
}
