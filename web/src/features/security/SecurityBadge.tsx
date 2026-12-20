import { Link } from "react-router";
import { Badge } from "../../components/ui/badge";
import { formatNumber } from "../../lib/format";
import { useListPath } from "../fleet/instance";
import { useSecurityOverview } from "./api";
import { highestSeverity, totalCount } from "./model";
import { severityBadgeTone } from "./SeverityBadge";

/**
 * "<n> vulnerabilities" of one site or app in the colour of its worst finding, linking to the Security page.
 * Nothing when there are none or the target is not in the overview (shared query, one request for all badges).
 */
export function SecurityBadge({ kind, id }: { kind: "site" | "app"; id: string }) {
  const overview = useSecurityOverview();
  const listPath = useListPath();
  const target = overview.data?.targets?.find((t) => t.kind === kind && t.id === id && !t.preview);
  if (!target) return null;
  const n = totalCount(target.counts);
  const worst = highestSeverity(target.counts);
  if (n === 0 || worst === null) return null;
  return (
    <Link to={listPath(`/security?target=${kind}:${encodeURIComponent(id)}`)} className="relative z-10 inline-block rounded-full">
      <Badge tone={severityBadgeTone(worst)} dot>
        {formatNumber(n)} {n === 1 ? "vulnerability" : "vulnerabilities"}
      </Badge>
    </Link>
  );
}
