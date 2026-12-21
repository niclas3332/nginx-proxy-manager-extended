import { ExternalLink } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Dialog, DialogContent } from "../../components/ui/dialog";
import { Skeleton } from "../../components/ui/skeleton";
import { formatDateTime } from "../../lib/format";
import { useInstancePath } from "../fleet/instance";
import { useSecurityFinding } from "./api";
import { fixHint, safeLink, targetLabel, usageHint } from "./model";
import { PackagesDialog } from "./PackagesDialog";
import { SeverityBadge } from "./SeverityBadge";
import { targetPath } from "./TargetsTable";

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </>
  );
}

/** Link only for http(s) URLs; every other value stays plain text. */
function Ref({ url, label }: { url: string; label?: string }) {
  const href = safeLink(url);
  if (!href) return <span className="font-mono text-xs break-all">{label ?? url}</span>;
  return (
    <a href={href} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 break-all text-accent hover:underline">
      {label ?? url}
      <ExternalLink className="size-3.5 shrink-0" aria-hidden />
      <span className="sr-only"> (opens in a new tab)</span>
    </a>
  );
}

/** One finding: summary, details (plain text), the fix, installed versions, lockfiles, aliases and references. */
export function FindingDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const finding = useSecurityFinding(id);
  // The packages of the finding's target, in place; the dialog runs on the finding's instance.
  const [packages, setPackages] = useState(false);
  const path = useInstancePath();
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent wide title={finding.data ? finding.data.finding.vulnerability_id : "Vulnerability"} description={finding.data?.finding.summary}>
        <QueryState query={finding} loading={<Skeleton className="h-48 w-full" />}>
          {({ finding: f, vulnerability: v, osv_url }) => (
            <div className="space-y-4">
              <p className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={f.severity} />
                {f.score > 0 && <span className="text-[13px] text-muted">CVSS {f.score.toFixed(1)}</span>}
                {f.dev && <Badge>Dev</Badge>}
                {f.malicious && <Badge tone="danger">Malicious package</Badge>}
                {f.resolved_at && <Badge tone="ok">Resolved {formatDateTime(f.resolved_at)}</Badge>}
              </p>
              <p className="rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-sm font-medium">{fixHint(f.package, f.fixed_version)}</p>
              <dl className="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-1.5 text-sm">
                <Row label="Package">
                  <span className="font-mono text-[13px]">{f.package}</span> <span className="text-muted">({f.ecosystem})</span>
                </Row>
                <Row label="Installed">
                  <span className="font-mono text-[13px]">{(f.versions ?? []).join(", ")}</span>
                </Row>
                <Row label="Target">
                  {f.target.name ? targetLabel(f.target.name, f.preview) : "deleted"} <span className="text-muted">({f.target.kind})</span>
                  {f.target.name && (f.target.kind === "site" || f.target.kind === "app") && (
                    <span className="ml-2 inline-flex flex-wrap gap-x-3">
                      <button type="button" className="text-[13px] font-medium text-accent hover:underline" onClick={() => setPackages(true)}>
                        Show its packages
                      </button>
                      <Link to={path(targetPath(f.target))} className="text-[13px] font-medium text-accent hover:underline">
                        Open {f.target.kind}
                      </Link>
                    </span>
                  )}
                  {packages && (f.target.kind === "site" || f.target.kind === "app") && (
                    <PackagesDialog
                      target={{ kind: f.target.kind, id: f.target.id, name: f.target.name, preview: f.preview ?? "" }}
                      onClose={() => setPackages(false)}
                    />
                  )}
                </Row>
                <Row label="Usage">
                  {usageHint(f.usage) ?? "Unknown"} <span className="text-muted">(a hint from the import check, not proof)</span>
                </Row>
                <Row label="Lockfiles">
                  <span className="font-mono text-xs break-all">{(f.lockfiles ?? []).join(", ") || "–"}</span>
                </Row>
                {(f.aliases ?? []).length > 0 && (
                  <Row label="Aliases">
                    <span className="font-mono text-[13px]">{(f.aliases ?? []).join(", ")}</span>
                  </Row>
                )}
                <Row label="First seen">{formatDateTime(f.first_seen_at)}</Row>
                {f.published_at && <Row label="Published">{formatDateTime(f.published_at)}</Row>}
              </dl>
              {v?.details ? (
                <div>
                  <h3 className="mb-1 text-sm font-medium">Details</h3>
                  <p className="max-h-72 overflow-y-auto rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px] break-words whitespace-pre-wrap">{v.details}</p>
                </div>
              ) : null}
              <div>
                <h3 className="mb-1 text-sm font-medium">Links</h3>
                <ul className="space-y-1 text-[13px]">
                  <li>
                    <Ref url={osv_url} label="Open on OSV.dev" />
                  </li>
                  {(v?.references ?? []).map((r, i) => (
                    <li key={`${i}-${r.url}`}>
                      <span className="mr-1.5 text-muted">{r.type}</span>
                      <Ref url={r.url} />
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </QueryState>
      </DialogContent>
    </Dialog>
  );
}
