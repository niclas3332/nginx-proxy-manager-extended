import { ChevronDown, ChevronRight } from "lucide-react";
import { Fragment, useState } from "react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { scenarioLabel } from "../rules/model";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatRelative } from "../../lib/format";
import { countryName } from "../analytics/isoNumeric";
import { useCan } from "../auth/useMe";
import { InstanceProvider } from "../fleet/instance";
import { RemoveDecisionButton } from "../scanner/RemoveDecision";
import { instancesLabel } from "../fleet/fleetGroup";
import { AddressLinksMenu } from "../threats/AddressLinks";
import { BlockEvidence } from "../threats/BlockEvidence";
import { ProfileLink } from "../threats/ProfileLink";
import { originLabel, type HistoryRow } from "./merge";

const endText: Record<string, string> = {
  deleted: "deleted at the Local API",
  removed: "removed in npme",
  gone: "no longer listed",
  stopped: "CrowdSec stopped",
  expired: "expired",
};

/** Decisions npme made itself (scanner auto blocks pushed as alerts): their rows can show the requests behind them. */
const fromNpme = (r: HistoryRow) =>
  r.origin_class === "npme" || r.scenario === "npme/scanner";

/**
 * History of CrowdSec decisions; Remove (only on active rows) deletes the decision on the row's instance. The value
 * opens the address profile (All), the link menu its other views; rows of npme's own decisions fold open the
 * requests that led to the block. total: the instances that answered (a row on all of them says "All instances").
 */
export function DecisionsTable({
  rows,
  showInstance,
  readOnly,
  total = 0,
}: {
  rows: HistoryRow[];
  showInstance: boolean;
  readOnly: Set<string>;
  total?: number;
}) {
  const [open, setOpen] = useState<Set<string>>(() => new Set());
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
          const key = `${r.lapi_key}:${r.decision_id}`;
          const why = fromNpme(r) && r.first_seen > 0 && !r.value.includes("/");
          const expanded = why && open.has(key);
          const names = r.instances.map((i) => i.name).join(", ");
          const all = total > 1 && r.instances.length >= total;
          return (
            <Fragment key={key}>
              <TR>
                <TD className="max-w-56 font-mono text-[13px]">
                  <span className="flex min-w-0 items-center gap-1">
                    {why && (
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-6 shrink-0"
                        aria-expanded={expanded}
                        aria-label={`${expanded ? "Hide" : "Show"} the requests that led to the block of ${r.value}`}
                        onClick={() =>
                          setOpen((s) => {
                            const n = new Set(s);
                            if (n.has(key)) n.delete(key);
                            else n.add(key);
                            return n;
                          })
                        }
                      >
                        {expanded ? (
                          <ChevronDown aria-hidden />
                        ) : (
                          <ChevronRight aria-hidden />
                        )}
                      </Button>
                    )}
                    <ProfileLink
                      ip={r.value}
                      className="truncate"
                      title={r.value}
                    />
                    <AddressLinksMenu
                      ip={r.value}
                      since={r.first_seen || undefined}
                    />
                  </span>
                </TD>
                {showInstance && (
                  <TD className="max-w-40 text-[13px]">
                    {all ? (
                      <Badge
                        tone="accent"
                        title={`The same decision on ${names} (one Local API)`}
                      >
                        {instancesLabel(
                          { instances: r.instances, all: true },
                          total,
                        )}
                      </Badge>
                    ) : (
                      <span className="block truncate" title={names}>
                        {names}
                      </span>
                    )}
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
              {expanded && (
                <TR>
                  <TD colSpan={99} className="bg-raised/40">
                    <BlockEvidence ip={r.value} at={r.first_seen} compact />
                  </TD>
                </TR>
              )}
            </Fragment>
          );
        })}
      </TBody>
    </Table>
  );
}
