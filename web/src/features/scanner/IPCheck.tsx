import { useIsFetching } from "@tanstack/react-query";
import { useState } from "react";
import { useSearchParams } from "react-router";
import { qk } from "../../api/keys";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { InstanceBanners } from "../fleet/InstanceBanners";
import type { InstanceRef } from "../fleet/instance";
import { useFleetInstances, useLiveFleet, useSelection, type Tagged } from "../fleet/lists";
import { BlockEvidence } from "../threats/BlockEvidence";
import { BlockStatePanel } from "../threats/BlockState";
import { originAt, originRef, type OriginFleet } from "../threats/fleetOrigin";
import type { IPBlockCheck } from "./api";

type Check = Tagged<IPBlockCheck>;
type Block = NonNullable<IPBlockCheck["scanner"]>[number] & { _instance: InstanceRef };

/**
 * The block whose requests explain the result: the newest active scanner block of the address on any instance, and
 * its origin: the row's instance for its own block; for a fleet copy the origin it carries (All for a block an admin
 * made) and its start there; for a copy made before npme carried the origin the instance that holds the same address
 * as its own block made within 2 minutes (the one that reported it), else undefined (All).
 */
export function explainBlock(checks: readonly Check[], fleet?: OriginFleet): { at: number; origin: InstanceRef | undefined } | null {
  const all: Block[] = checks.flatMap((c) => (c.scanner ?? []).map((b) => ({ ...b, _instance: c._instance })));
  const active = all.filter((b) => b.active);
  const list = active.length > 0 ? active : all;
  if (list.length === 0) return null;
  const b = list.reduce((x, y) => (Date.parse(y.created_at) > Date.parse(x.created_at) ? y : x));
  const at = Date.parse(b.created_at);
  if (!b.fleet) return { at, origin: b._instance };
  if (b.origin && fleet) return { at: originAt(b.origin) || at, origin: b.reason === "fleet:manual" ? undefined : originRef(b.origin, fleet) };
  const own = all.find((x) => !x.fleet && x.ip === b.ip && Math.abs(Date.parse(x.created_at) - at) <= 120_000);
  return { at, origin: own ? own._instance : undefined };
}

/**
 * The answer of the check: the block state of every asked instance with Unblock / Block / Allow and the instance
 * choice (the profile's BlockStatePanel: scanner, fleet, honeypot and CrowdSec ban or captcha), then the requests
 * that led to the newest block (not the refused requests after it).
 */
function Result({ ip }: { ip: string }) {
  const selection = useSelection().value;
  const checks = useLiveFleet<IPBlockCheck>("check-ip-block", { ip }, (b) => [b as IPBlockCheck], { key: [...qk.scanner, "check", ip], retry: () => false });
  const fleet = useFleetInstances();
  if (checks.query.isError) return <ProblemAlert problem={toProblem(checks.query.error)} />;
  if (!checks.query.data) return null;
  // A malformed address fails on every instance alike: one line instead of a banner per instance.
  if (checks.query.data.length === 0 && checks.instances?.length && checks.instances.every((i) => i.error === "invalid_input")) {
    return <p className="text-[13px] text-danger">Enter one IPv4 or IPv6 address, for example 203.0.113.9.</p>;
  }
  const never = checks.query.data.filter((c) => c.never_blocked).map((c) => c._instanceName);
  const why = explainBlock(checks.query.data, fleet);
  return (
    <div className="space-y-3">
      <InstanceBanners instances={checks.instances} what="the address check" />
      {never.length > 0 && (
        <p className="text-[13px] text-muted">
          Never blocked{checks.query.data.length > 1 ? ` on ${never.join(", ")}` : ""} (loopback, trusted proxy, allow list or private network).
        </p>
      )}
      <BlockStatePanel ip={ip} selection={selection} />
      {why && (
        <section aria-label="Why it was blocked" className="space-y-2">
          <h3 className="text-sm font-medium">
            Why it was blocked
            <span className="ml-2 font-normal text-muted">
              block at {formatDateTime(why.at)}
              {why.origin !== undefined && checks.query.data.length > 1 ? ` on ${fleet.nameOf(why.origin)}` : why.origin === undefined && checks.query.data.length > 1 ? ", requests of every instance" : ""}
            </span>
          </h3>
          <BlockEvidence ip={ip} at={why.at} origin={why.origin} compact />
        </section>
      )}
    </div>
  );
}

/**
 * Field "Check an address": whether the scanner blocker or CrowdSec blocks it on the selected instances, its actions
 * and the requests that led to the block. ?ip= in the page URL checks that address at once (badge links of the
 * analytics views).
 */
export function IPCheck() {
  const [sp] = useSearchParams();
  const start = (sp.get("ip") ?? "").trim().slice(0, 64);
  const [input, setInput] = useState(start);
  const [ip, setIp] = useState(start);
  // The check of ip on this instance (["scanner", "check", ip]), another one (["i", id, …]) or every one (… "fleet").
  const pending =
    useIsFetching({
      predicate: (q) => {
        const k = q.queryKey;
        const i = k.indexOf("check");
        return i > 0 && k[i - 1] === "scanner" && k[i + 1] === ip;
      },
    }) > 0;
  return (
    <section aria-labelledby="ip-check-title" className="space-y-3">
      <h2 id="ip-check-title" className="text-[15px] font-semibold">
        Check an address
      </h2>
      <form
        className="flex max-w-md gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setIp(input.trim());
        }}
      >
        <Input mono placeholder="For example 203.0.113.9" aria-label="Address to check" value={input} onChange={(e) => setInput(e.target.value)} />
        <Button type="submit" variant="secondary" pending={ip !== "" && pending}>
          Check
        </Button>
      </form>
      {ip !== "" && <Result key={ip} ip={ip} />}
    </section>
  );
}
