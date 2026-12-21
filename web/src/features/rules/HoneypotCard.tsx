import { Link } from "react-router";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format";
import { instancePath } from "../fleet/instance";
import type { Tagged } from "../fleet/lists";
import type { RulesView } from "./api";

/** The honeypot hosts of the rule card "Honeypot hosts": domains, hits, last hit and "would have banned" per host. */
export function HoneypotList({ views, showInstance }: { views: Tagged<RulesView>[]; showInstance: boolean }) {
  const rows = views.flatMap((v) => (v.honeypots ?? []).map((h) => ({ ...h, _instance: v._instance, _instanceName: v._instanceName })));
  if (rows.length === 0) {
    return <p className="text-[13px] text-muted">No honeypot host yet. Create one under Hosts with the kind Honeypot.</p>;
  }
  return (
    <Table>
      <THead>
        <tr>
          <TH>Honeypot</TH>
          {showInstance && <TH>Instance</TH>}
          <TH className="text-right">Hits</TH>
          <TH>Last hit</TH>
          <TH className="text-right" title="Requests from addresses that are never blocked (counted once per address and hour): only logged.">
            Would have banned
          </TH>
        </tr>
      </THead>
      <TBody>
        {rows.map((h) => {
          const domains = h.domains ?? [];
          return (
            <TR key={`${h._instance ?? "local"}:${h.host_id}`}>
              <TD className="max-w-72">
                <Link to={instancePath(h._instance, `/hosts/${h.host_id}`)} className="block truncate font-mono text-[13px] hover:underline" title={domains.join(", ")}>
                  {domains[0] ?? h.host_id}
                </Link>
                {domains.length > 1 && <span className="text-xs text-muted">+{domains.length - 1} more</span>}
              </TD>
              {showInstance && <TD className="max-w-32 truncate text-[13px]">{h._instanceName}</TD>}
              <TD className="text-right text-[13px] tabular-nums">{formatNumber(h.hits_24h)}</TD>
              <TD className="text-[13px]">
                {h.last_hit_at ? (
                  <span title={formatDateTime(h.last_hit_at)}>{formatRelative(h.last_hit_at)}</span>
                ) : (
                  <span className="text-muted">None since start</span>
                )}
              </TD>
              <TD className="text-right text-[13px] tabular-nums">{formatNumber(h.would_ban_24h)}</TD>
            </TR>
          );
        })}
      </TBody>
    </Table>
  );
}
