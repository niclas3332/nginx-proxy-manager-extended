import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatMs, formatRelative } from "../../lib/format";
import { downRuleText, locationError, type Monitor } from "./model";
import { StateBadge } from "./StateBadge";

/** "Checked from" sentence of a monitor that checks from several locations. */
function checkFromText(m: Monitor): string {
  if (m.check_from.mode === "all") return "Checked from this instance and every instance of the fleet.";
  return "Checked from the selected instances.";
}

/**
 * The state of each location of a monitor that checks from several instances (the controller keeps it in memory:
 * unknown after a restart, pending after a resume until results arrive). Renders nothing without locations.
 */
export function LocationsCard({ m }: { m: Monitor }) {
  const locations = m.locations ?? [];
  if (locations.length === 0) return null;
  return (
    <Card>
      <CardHeader
        title="Locations"
        description={`${checkFromText(m)} ${downRuleText(m.down_rule)} Offline or unknown locations are ignored.`}
      />
      <CardContent>
        <Table>
          <THead>
            <tr>
              <TH>Location</TH>
              <TH>State</TH>
              <TH className="hidden sm:table-cell">Response</TH>
              <TH className="hidden sm:table-cell">Last check</TH>
              <TH>Last error</TH>
            </tr>
          </THead>
          <TBody>
            {locations.map((l) => {
              const error = locationError(l);
              return (
                <TR key={l.id}>
                  <TD className="max-w-40 font-medium">
                    <span className="block truncate">{l.name}</span>
                  </TD>
                  <TD>
                    <StateBadge state={l.state} />
                  </TD>
                  <TD className="hidden text-[13px] whitespace-nowrap tabular-nums sm:table-cell">
                    {l.last_ms >= 0 ? formatMs(l.last_ms) : <span className="text-muted">–</span>}
                  </TD>
                  <TD className="hidden text-[13px] whitespace-nowrap sm:table-cell">
                    {l.last_check_at ? (
                      <span title={formatDateTime(l.last_check_at)}>{formatRelative(l.last_check_at)}</span>
                    ) : (
                      <span className="text-muted">Not yet</span>
                    )}
                  </TD>
                  <TD className="max-w-48 text-[13px] sm:max-w-sm">
                    <span className="block break-words">{error || <span className="text-muted">–</span>}</span>
                  </TD>
                </TR>
              );
            })}
          </TBody>
        </Table>
      </CardContent>
    </Card>
  );
}
