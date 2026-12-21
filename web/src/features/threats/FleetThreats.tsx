import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { Link } from "react-router";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatNumber } from "../../lib/format";
import { countryName } from "../analytics/isoNumeric";
import type { AnalyticsState } from "../analytics/state";
import { listPath } from "../fleet/instance";
import type { Tagged } from "../fleet/merge";
import { ADDRESS_LIMIT, REFUSED, requestsHref, RULE_HIT, type ThreatRange } from "./api";
import { instanceSetLabel } from "../fleet/notes";
import { hashAddresses } from "./addrHash";
import { sharedAddresses, type MergedThreats, type ThreatAddress } from "./merge";
import { ProfileLink } from "./ProfileLink";

/**
 * The fleet view of the Threats page (All on a controller): refused requests, detected and blocked addresses per
 * instance, and the addresses that several instances saw (by the address hashes under salt; the address text comes
 * from the address lists). rawText: "Only inside the raw retention (…)".
 */
export function FleetThreats({
  data,
  addresses,
  salt,
  state,
  range,
  rawText,
}: {
  data: MergedThreats;
  addresses: Tagged<ThreatAddress>[];
  salt: string;
  state: AnalyticsState;
  range: ThreatRange;
  rawText: string;
}) {
  const ips = useMemo(() => [...new Set(addresses.map((a) => a.ip))].sort(), [addresses]);
  const hashes = useQuery({ queryKey: ["threat-address-hashes", salt, ips], queryFn: () => hashAddresses(salt, ips), staleTime: Infinity, enabled: data.fleet !== null });
  const all = useMemo(
    () => sharedAddresses(addresses, data.fleet && hashes.data ? { fleet: data.fleet, hashOf: hashes.data, hashed: data.hashed } : undefined),
    [addresses, data.fleet, data.hashed, hashes.data],
  );
  const shared = all.filter((a) => a.ip);
  const unknown = all.length - shared.length;
  const link = "text-accent hover:underline";
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card>
        <CardHeader title="Per instance" description="Each instance's own numbers. The totals above count an address seen on several instances once." />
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
        <CardHeader
          title="Addresses seen on several instances"
          description={data.addressPending ? "Refused, rule-hit or blocked addresses that at least two instances saw in the range, counts summed" : `${formatNumber(all.length)} refused, rule-hit or blocked ${all.length === 1 ? "address" : "addresses"} that at least two instances saw in the range, counts summed`}
        />
        <CardContent className="space-y-2">
          {data.addressPending ? (
            <SkeletonRows rows={3} />
          ) : all.length === 0 ? (
            <p className="py-4 text-center text-[13px] text-muted">No address reached more than one instance.</p>
          ) : shared.length === 0 ? null : (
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
                        {instanceSetLabel(
                          a.instances.map((i) => i.name),
                          data.instances.length,
                        )}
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
          {unknown > 0 && (
            <p className="text-xs text-muted">
              {formatNumber(unknown)} more {unknown === 1 ? "address is" : "addresses are"} in this count but not in the table: no instance has {unknown === 1 ? "it" : "them"} among its{" "}
              {ADDRESS_LIMIT} top addresses, so the page does not know the address text (instances send only keyed hashes).
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
