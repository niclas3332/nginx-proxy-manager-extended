import { useMemo } from "react";
import { Link } from "react-router";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatNumber } from "../../lib/format";
import { countryName } from "../analytics/isoNumeric";
import type { AnalyticsState } from "../analytics/state";
import { listPath } from "../fleet/instance";
import type { Tagged } from "../fleet/merge";
import { REFUSED, requestsHref, RULE_HIT, type ThreatRange } from "./api";
import { sharedAddresses, type MergedThreats, type ThreatAddress } from "./merge";
import { ProfileLink } from "./ProfileLink";



/**
 * The fleet view of the Threats page (All on a controller): refused requests, detected and blocked addresses per
 * instance, and the addresses that several instances saw. rawText: "Only inside the raw retention (…)".
 */
export function FleetThreats({ data, addresses, state, range, rawText }: { data: MergedThreats; addresses: Tagged<ThreatAddress>[]; state: AnalyticsState; range: ThreatRange; rawText: string }) {
  const shared = useMemo(() => sharedAddresses(addresses), [addresses]);
  const link = "text-accent hover:underline";
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card>
        <CardHeader title="Per instance" description="Each instance counts its own addresses; an address seen by two instances counts on both." />
        <CardContent>
          <Table>
            <THead>
              <tr>
                <TH>Instance</TH>
                <TH className="text-right">Refused requests</TH>
                <TH className="text-right">Detected</TH>
                <TH className="text-right">Blocked</TH>
              </tr>
            </THead>
            <TBody>
              {data.instances.map((i) => {
                const sel = i.ref ?? "local";
                return (
                  <TR key={sel}>
                    <TD className="max-w-40 truncate text-[13px]">{i.name}</TD>
                    <TD className="text-right text-[13px] tabular-nums">
                      <Link className={link} to={requestsHref(state, range, { conds: [REFUSED] }, sel)}>
                        {formatNumber(i.rejected)}
                      </Link>
                    </TD>
                    <TD className="text-right text-[13px] tabular-nums">
                      {i.detected === null ? (
                        <span className="text-muted" title={rawText}>
                          –
                        </span>
                      ) : (
                        <Link className={link} to={requestsHref(state, range, { conds: [RULE_HIT] }, sel)}>
                          {formatNumber(i.detected)}
                        </Link>
                      )}
                    </TD>
                    <TD className="text-right text-[13px] tabular-nums">
                      {i.blocked === null ? (
                        <span className="text-muted" title={rawText}>
                          –
                        </span>
                      ) : (
                        <Link className={link} to={listPath(i.ref, "/blocked-ips")}>
                          {formatNumber(i.blocked)}
                        </Link>
                      )}
                    </TD>
                  </TR>
                );
              })}
            </TBody>
          </Table>
          {data.instances.some((i) => !i.raw) && <p className="mt-2 text-xs text-muted">–: {rawText}.</p>}
        </CardContent>
      </Card>
      <Card>
        <CardHeader title="Addresses seen on several instances" description="Refused or rule-hit addresses that at least two instances saw in the range, counts summed" />
        <CardContent>
          {shared.length === 0 ? (
            <p className="py-4 text-center text-[13px] text-muted">No address reached more than one instance.</p>
          ) : (
            <Table>
              <THead>
                <tr>
                  <TH>Address</TH>
                  <TH>Instances</TH>
                  <TH className="text-right">Refused</TH>
                  <TH className="hidden text-right sm:table-cell">Rule hits</TH>
                  <TH className="hidden lg:table-cell">Last seen</TH>
                </tr>
              </THead>
              <TBody>
                {shared.slice(0, 50).map((a) => (
                  <TR key={a.ip}>
                    <TD className="max-w-48 text-[13px]">
                      <ProfileLink ip={a.ip} className="block truncate font-mono" />
                      <span className="block truncate text-xs text-muted">{[a.country ? countryName(a.country) : "", a.asn_org].filter(Boolean).join(" · ")}</span>
                    </TD>
                    <TD className="max-w-48 text-[13px]">
                      <span className="block truncate" title={a.instances.map((i) => i.name).join(", ")}>
                        {a.instances.map((i) => i.name).join(", ")}
                      </span>
                    </TD>
                    <TD className="text-right text-[13px] tabular-nums">{formatNumber(a.rejected)}</TD>
                    <TD className="hidden text-right text-[13px] tabular-nums sm:table-cell">{formatNumber(a.rule_hits)}</TD>
                    <TD className="hidden text-[13px] whitespace-nowrap lg:table-cell">{a.last_seen ? formatDateTime(a.last_seen) : "–"}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
