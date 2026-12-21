import { Badge } from "../../components/ui/badge";
import { scenarioLabel } from "../rules/model";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatRelative } from "../../lib/format";
import { countryName } from "../analytics/isoNumeric";
import { useCan } from "../auth/useMe";
import { InstanceProvider } from "../fleet/instance";
import { RemoveDecisionButton } from "../scanner/RemoveDecision";
import { originLabel, type HistoryRow } from "./merge";

const endText: Record<string, string> = {
  deleted: "deleted at the Local API",
  removed: "removed in npme",
  gone: "no longer listed",
  stopped: "CrowdSec stopped",
  expired: "expired",
};

/** History of CrowdSec decisions; Remove (only on active rows) deletes the decision on the row's instance. */
export function DecisionsTable({
  rows,
  showInstance,
  readOnly,
}: {
  rows: HistoryRow[];
  showInstance: boolean;
  readOnly: Set<string>;
}) {
  const can = useCan();
  const canRemove = can("scanner:write", "*");
  if (rows.length === 0) {
    return (
      <p className="rounded-xl border border-dashed border-line px-4 py-6 text-center text-sm text-muted">
        No decisions match.
      </p>
    );
  }
  return (
    <Table>
      <THead>
        <tr>
          <TH>Value</TH>
          {showInstance && <TH>Instance</TH>}
          <TH>Type</TH>
          <TH className="hidden md:table-cell">Origin</TH>
          <TH className="hidden lg:table-cell">Scenario</TH>
          <TH className="hidden sm:table-cell">Country</TH>
          <TH>State</TH>
          {canRemove && (
            <TH>
              <span className="sr-only">Actions</span>
            </TH>
          )}
        </tr>
      </THead>
      <TBody>
        {rows.map((r) => {
          // The first instance that reported the row and can be changed from here.
          const owner = r.instances.find(
            (i) => !readOnly.has(i.ref ?? "local"),
          );
          return (
            <TR key={`${r.lapi_key}:${r.decision_id}`}>
              <TD className="max-w-56 font-mono text-[13px]">
                <span className="block truncate" title={r.value}>
                  {r.value}
                </span>
              </TD>
              {showInstance && (
                <TD className="max-w-40 text-[13px]">
                  <span
                    className="block truncate"
                    title={r.instances.map((i) => i.name).join(", ")}
                  >
                    {r.instances.map((i) => i.name).join(", ")}
                  </span>
                </TD>
              )}
              <TD className="text-[13px]">
                <Badge tone={r.type === "captcha" ? "warn" : "neutral"}>
                  {r.type}
                </Badge>
              </TD>
              <TD className="hidden text-[13px] md:table-cell">
                {originLabel(r.origin_class)}
              </TD>
              <TD className="hidden max-w-56 text-[13px] lg:table-cell">
                <span className="block truncate" title={r.scenario}>
                  {scenarioLabel(r.scenario)}
                </span>
              </TD>
              <TD className="hidden text-[13px] sm:table-cell">
                {r.country ? countryName(r.country) : "–"}
              </TD>
              <TD className="text-[13px] whitespace-nowrap">
                {r.active ? (
                  <span title={formatDateTime(r.until)}>
                    Active, ends {formatRelative(r.until)}
                  </span>
                ) : (
                  <span
                    className="text-muted"
                    title={formatDateTime(r.ended_at)}
                  >
                    Ended {formatRelative(r.ended_at)}
                    {r.end_reason &&
                      ` (${endText[r.end_reason] ?? r.end_reason})`}
                  </span>
                )}
              </TD>
              {canRemove && (
                <TD className="text-right whitespace-nowrap">
                  {r.active && owner && (
                    <InstanceProvider value={owner.ref}>
                      <RemoveDecisionButton
                        id={r.decision_id}
                        value={r.value}
                      />
                    </InstanceProvider>
                  )}
                </TD>
              )}
            </TR>
          );
        })}
      </TBody>
    </Table>
  );
}
