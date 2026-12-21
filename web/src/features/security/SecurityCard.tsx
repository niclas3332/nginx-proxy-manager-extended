import { useMemo } from "react";
import { Link } from "react-router";
import { Badge } from "../../components/ui/badge";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { formatRelative } from "../../lib/format";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { listPath } from "../fleet/instance";
import { useFleetInstances, useSelection } from "../fleet/lists";
import { useSecurityOverviews } from "./api";
import { highestSeverity, mergeOverviews, severityRank, severities, targetParam, totalCount, asSeverity } from "./model";
import { SeverityBadge } from "./SeverityBadge";

/** Dashboard card: open findings by severity and the three targets with the worst ones (no previews); hidden without targets. */
export function SecurityCard() {
  const fleet = useFleetInstances();
  const selection = useSelection();
  const { query: overview, instances } = useSecurityOverviews();
  const list = useMemo(() => overview.data ?? [], [overview.data]);
  const targets = useMemo(
    () => list.flatMap((x) => (x.targets ?? []).filter((t) => !t.preview).map((t) => ({ ...t, _instance: x._instance, _instanceName: x._instanceName }))),
    [list],
  );
  const showInstance = fleet.isController && selection.value === "all";
  if (list.length === 0 || targets.length === 0) return null;
  const o = mergeOverviews(list);
  const worst = targets
    .map((t) => ({ t, s: highestSeverity(t.counts) }))
    .filter((x) => x.s !== null)
    .sort((a, b) => severityRank(b.s!) - severityRank(a.s!) || totalCount(b.t.counts) - totalCount(a.t.counts))
    .slice(0, 3);
  const open = totalCount(o.counts);
  // One line for the first instance that needs attention; with several instances it names the instance.
  const warned = list.find((x) => x.forced_off || x.stored_invalid || !x.enabled || x.stale);
  const lead = warned && showInstance ? `${warned._instanceName}: ` : "";
  const warning = !warned
    ? null
    : warned.forced_off
      ? `${lead}Scanning is turned off by NPME_SECURITY_SCAN=off.`
      : warned.stored_invalid
        ? `${lead}Stored security settings were unreadable. Scanning is off.`
        : !warned.enabled
          ? `${lead}Scanning is turned off.`
          : `${lead}The last successful scan is older than 3 days.`;
  return (
    <Card>
      <CardHeader
        title="Security"
        actions={
          <Link to={selection.value === "all" ? "/security" : `/security?instance=${encodeURIComponent(selection.value)}`} className="text-[13px] font-medium text-accent hover:underline">
            View all
          </Link>
        }
      />
      <CardContent className="space-y-3">
        <InstanceBanners instances={instances} what="security scans" />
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
              <li key={`${t._instance ?? "local"}:${t.kind}:${t.id}`} className="flex items-center justify-between gap-3">
                <Link to={listPath(selection.value === "all" ? undefined : selection.value, `/security?target=${encodeURIComponent(targetParam(t._instance, t.kind, t.id, showInstance))}`)} className="min-w-0 truncate hover:underline">
                  {t.name}
                  {showInstance && <span className="ml-1.5 text-xs text-muted">{t._instanceName}</span>}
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
