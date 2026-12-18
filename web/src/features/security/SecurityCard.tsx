import { Link } from "react-router";
import { Badge } from "../../components/ui/badge";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { formatRelative } from "../../lib/format";
import { useSecurityOverview } from "./api";
import { highestSeverity, severityRank, severities, totalCount, asSeverity } from "./model";
import { SeverityBadge } from "./SeverityBadge";

/** Dashboard card: open findings by severity and the three targets with the worst ones (no previews); hidden without targets. */
export function SecurityCard() {
  const overview = useSecurityOverview();
  const o = overview.data;
  const targets = (o?.targets ?? []).filter((t) => !t.preview);
  if (!o || targets.length === 0) return null;
  const worst = targets
    .map((t) => ({ t, s: highestSeverity(t.counts) }))
    .filter((x) => x.s !== null)
    .sort((a, b) => severityRank(b.s!) - severityRank(a.s!) || totalCount(b.t.counts) - totalCount(a.t.counts))
    .slice(0, 3);
  const open = totalCount(o.counts);
  const warning = o.forced_off
    ? "Scanning is turned off by NPME_SECURITY_SCAN=off."
    : o.stored_invalid
      ? "Stored security settings were unreadable. Scanning is off."
      : !o.enabled
        ? "Scanning is turned off."
        : o.stale
          ? "The last successful scan is older than 3 days."
          : null;
  return (
    <Card>
      <CardHeader
        title="Security"
        actions={
          <Link to="/security" className="text-[13px] font-medium text-accent hover:underline">
            View all
          </Link>
        }
      />
      <CardContent className="space-y-3">
        {warning && <p className="text-[13px] text-warn">{warning}</p>}
        {open === 0 ? (
          <Badge tone="ok" dot>
            No open findings
          </Badge>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {severities.map((s) => (o.counts[s] > 0 ? <SeverityBadge key={s} severity={s} count={o.counts[s]} /> : null))}
          </div>
        )}
        {worst.length > 0 && (
          <ul className="space-y-1.5 text-sm">
            {worst.map(({ t, s }) => (
              <li key={`${t.kind}:${t.id}`} className="flex items-center justify-between gap-3">
                <Link to={`/security?target=${t.kind}:${encodeURIComponent(t.id)}`} className="min-w-0 truncate hover:underline">
                  {t.name}
                </Link>
                <SeverityBadge severity={asSeverity(s!)} count={totalCount(t.counts)} />
              </li>
            ))}
          </ul>
        )}
        <p className="text-[13px] text-muted">{o.last_success_at ? `Last successful scan ${formatRelative(o.last_success_at)}` : "No successful scan yet"}</p>
      </CardContent>
    </Card>
  );
}
