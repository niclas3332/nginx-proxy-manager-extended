// The block state of one address on every instance with its actions (owner UX round 2026-12-21, items 1 and 21):
// per instance whether a scanner block, a fleet block copy or a CrowdSec decision blocks it, Unblock / Block / Allow
// with the choice of instances, and right below the requests that led to the latest block.
import { useMemo, useState } from "react";
import { ApiError, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { scenarioLabel } from "../rules/model";
import { InstanceChooser, useInstanceSkip, type ChooserTarget } from "../fleet/InstanceChooser";
import { InstanceProvider, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, useLiveFleet, type Selection } from "../fleet/lists";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { AllowAddressDialog } from "../scanner/AllowDialog";
import { BlockDialog } from "../scanner/BlockDialog";
import { invalidateBlockState } from "../scanner/invalidateBlockState";
import { BlockEvidence } from "./BlockEvidence";
import { originAt, originRef, originText, type OriginFleet } from "./fleetOrigin";
import { blockReasonLabel } from "./labels";
import type { MergedProfile, ProfileBlock } from "./merge";

type Check = components["schemas"]["CheckIPBlockOutputBody"];
type ScannerBlock = components["schemas"]["ScannerBlockBody"];
type Decision = components["schemas"]["CrowdsecDecisionBody"];

/** One unblock target: the local blocks and decisions of an instance, or the fleet block (on the controller). */
type UnblockRow = { kind: "instance"; blocks: ScannerBlock[]; decisions: Decision[] } | { kind: "fleet"; id: string };

const refKey = (r: InstanceRef) => r ?? "local";

/**
 * The instance a block was made on: a scanner block on its own instance; a fleet copy on its origin (the instance that
 * made the fleet block; All for a block an admin made, whose address may have hit any instance). A copy made before
 * npme carried the origin: the instance that holds the same address as its own (non-fleet) block made within 2
 * minutes of it; else undefined (All).
 */
export function blockOrigin(blocks: readonly ProfileBlock[], b: ProfileBlock, fleet?: OriginFleet): InstanceRef | undefined {
  if (b.kind !== "fleet") return b.instance;
  if (b.origin && fleet) return b.reason === "fleet:manual" ? undefined : originRef(b.origin, fleet);
  const own = blocks.find((x) => x.kind !== "fleet" && x.target === b.target && Math.abs(x.created_at - b.created_at) <= 120_000);
  return own ? own.instance : undefined;
}

/** The block the evidence explains: the newest active block of the address itself, else its newest block. */
export function explainedBlock(blocks: readonly ProfileBlock[], ip: string): ProfileBlock | undefined {
  const own = blocks.filter((b) => b.target === ip || b.target === `${ip}/32` || b.target === `${ip}/128`);
  const list = own.length > 0 ? own : blocks;
  return list.find((b) => b.active) ?? list[0];
}

function stateOf(c: Check, fleet: OriginFleet): { text: string; tone: "danger" | "warn" | "ok" | "neutral" } {
  if (c.never_blocked) return { text: "Never blocked (allow list or protected)", tone: "ok" };
  const local = (c.scanner ?? []).filter((b) => !b.fleet);
  const copies = (c.scanner ?? []).filter((b) => b.fleet);
  const ban = (c.crowdsec ?? []).filter((d) => d.applied && d.type === "ban");
  const parts = [
    ...local.map((b) => `Blocked: ${blockReasonLabel(b.reason) || "manual"}`),
    ...copies.map((b) => (b.origin ? `${originText(b.origin, fleet)}: ${blockReasonLabel(b.reason)}` : `Fleet block: ${blockReasonLabel(b.reason)}`)),
    ...ban.map((d) => `CrowdSec ban${d.scenario ? ` (${scenarioLabel(d.scenario)})` : ""}`),
  ];
  if (parts.length > 0) return { text: parts.join(" · "), tone: "danger" };
  if (c.captcha) return { text: "CrowdSec captcha", tone: "warn" };
  return { text: "Not blocked", tone: "neutral" };
}

/** Ends of the blocks of a check, for the State cell. */
function until(c: Check): string {
  const ends = (c.scanner ?? []).map((b) => (b.expires_at ? `until ${formatDateTime(b.expires_at)}` : "until unblocked"));
  return [...new Set(ends)].join(", ");
}

const notFound = (e: unknown) => e instanceof ApiError && (e.problem.code === "not_found" || e.problem.code === "block_not_found");

/**
 * The block state card of the address profile. selection: the instances to ask (the profile's). p: the merged
 * profile (for the evidence of the latest block); undefined while it loads.
 */
export function BlockStatePanel({ ip, selection, p }: { ip: string; selection: Selection; p?: MergedProfile }) {
  const fleet = useFleetInstances();
  const can = useCan();
  const checks = useLiveFleet<Check>("check-ip-block", { ip }, (b) => [b as Check], { key: [...qk.scanner, "check", ip], selection });
  const readOnly = useReadOnlyInstances(checks.instances);
  const skipOf = useInstanceSkip("scanner:write", readOnly);
  const [open, setOpen] = useState<"unblock" | "block" | "allow" | null>(null);
  const [here, setHere] = useState<{ ref: InstanceRef; what: "block" | "allow" } | null>(null);
  const rows = useMemo(() => checks.query.data ?? [], [checks.query.data]);
  const several = rows.length > 1;
  const canWrite = can("scanner:write", "*");

  const targets = useMemo((): ChooserTarget<UnblockRow>[] => {
    const out: ChooserTarget<UnblockRow>[] = [];
    let fleetID = "";
    let fleetSeen = false;
    for (const c of rows) {
      const blocks = (c.scanner ?? []).filter((b) => !b.fleet && b.active);
      const decisions = (c.crowdsec ?? []).filter((d) => d.type === "ban" || d.type === "captcha");
      if ((c.scanner ?? []).some((b) => b.fleet)) fleetSeen = true;
      // The controller's own copy: unblocking it there ends the fleet block on every instance.
      if (c._instance === null) fleetID = (c.scanner ?? []).find((b) => b.fleet)?.id ?? fleetID;
      if (blocks.length + decisions.length > 0) {
        out.push({ ref: c._instance, name: c._instanceName, row: { kind: "instance", blocks, decisions }, skip: skipOf(c._instance) });
      }
    }
    if (fleetSeen) {
      out.unshift({
        ref: null,
        name: "Fleet block (every instance)",
        row: { kind: "fleet", id: fleetID },
        skip: !fleet.isController ? "only the fleet controller ends a fleet block" : fleetID === "" ? "the controller holds no copy of it" : skipOf(null),
      });
    }
    return out;
  }, [rows, skipOf, fleet.isController]);

  const touched = rows.map((c) => c._instance);
  const block = p ? explainedBlock(p.blocks, ip) : undefined;
  const origin = block && p ? blockOrigin(p.blocks, block, fleet) : undefined;
  // a fleet copy: its origin's block start (the copy itself starts when this instance took it)
  const at = block ? (block.kind === "fleet" && originAt(block.origin)) || block.created_at : 0;

  return (
    <Card>
      <CardHeader
        title="Block state"
        description={several ? "On every instance; Unblock, Block and Allow ask which instances" : undefined}
        actions={
          canWrite ? (
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="secondary" disabled={targets.length === 0} onClick={() => setOpen("unblock")}>
                Unblock…
              </Button>
              <Button size="sm" variant="secondary" onClick={() => setOpen("block")}>
                Block…
              </Button>
              <Button size="sm" variant="secondary" onClick={() => setOpen("allow")}>
                Allow…
              </Button>
            </div>
          ) : undefined
        }
      />
      <CardContent className="space-y-4">
        {checks.query.isPending ? (
          <SkeletonRows rows={2} />
        ) : (
          <Table>
            <THead>
              <tr>
                {several && <TH>Instance</TH>}
                <TH>State</TH>
                {canWrite && several && <TH className="text-right">On this instance</TH>}
              </tr>
            </THead>
            <TBody>
              {rows.map((c) => {
                const s = stateOf(c, fleet);
                return (
                  <TR key={refKey(c._instance)}>
                    {several && <TD className="max-w-40 truncate text-[13px]">{c._instanceName}</TD>}
                    <TD className="text-[13px]">
                      <Badge tone={s.tone}>{s.text}</Badge>
                      {until(c) && <span className="ml-2 text-xs text-muted">{until(c)}</span>}
                    </TD>
                    {canWrite && several && (
                      <TD className="text-right whitespace-nowrap">
                        <Button size="sm" variant="ghost" disabled={!!skipOf(c._instance)} onClick={() => setHere({ ref: c._instance, what: "block" })}>
                          Block here
                        </Button>
                        <Button size="sm" variant="ghost" disabled={!!skipOf(c._instance)} onClick={() => setHere({ ref: c._instance, what: "allow" })}>
                          Allow here
                        </Button>
                      </TD>
                    )}
                  </TR>
                );
              })}
            </TBody>
          </Table>
        )}
        {block && (
          <section aria-label="Why it was blocked" className="space-y-2">
            <h3 className="text-sm font-medium">
              Why it was blocked
              <span className="ml-2 font-normal text-muted">
                {blockReasonLabel(block.reason) || "Block"} at {formatDateTime(at)}
                {block.kind === "fleet" && block.origin ? ` · ${originText(block.origin, fleet)}` : origin !== undefined && several ? ` on ${fleet.nameOf(origin)}` : ""}
              </span>
            </h3>
            <BlockEvidence ip={ip} at={at} origin={origin} />
          </section>
        )}
      </CardContent>
      <InstanceChooser<UnblockRow>
        open={open === "unblock"}
        onOpenChange={(o) => !o && setOpen(null)}
        title={`Unblock ${ip}`}
        description="Ends the scanner blocks and removes the CrowdSec decisions of the address on the chosen instances (a CrowdSec decision needs the machine login; it ends on every instance of that Local API)."
        actionLabel="Unblock"
        targets={targets}
        run={async (row, client) => {
          if (row.kind === "fleet") {
            unwrap(await client.DELETE("/api/v1/scanner/blocks/{id}", { params: { path: { id: row.id } } }));
            return "fleet block ended";
          }
          let n = 0;
          for (const b of row.blocks) {
            try {
              unwrap(await client.DELETE("/api/v1/scanner/blocks/{id}", { params: { path: { id: b.id } } }));
              n++;
            } catch (e) {
              if (!notFound(e)) throw e;
            }
          }
          for (const d of row.decisions) {
            try {
              unwrap(await client.DELETE("/api/v1/crowdsec/decisions/{id}", { params: { path: { id: d.id } } }));
              n++;
            } catch (e) {
              // A sibling with the same Local API may have removed it already.
              if (!notFound(e)) throw e;
            }
          }
          return n === 0 ? "nothing left to remove" : undefined;
        }}
        onFinished={() => void invalidateBlockState(touched)}
      />
      <BlockDialog open={open === "block"} onOpenChange={(o) => !o && setOpen(null)} ip={ip} />
      <AllowAddressDialog cidr={ip} open={open === "allow"} onOpenChange={(o) => !o && setOpen(null)} />
      {here && (
        <InstanceProvider value={here.ref}>
          <BlockDialog open={here.what === "block"} onOpenChange={(o) => !o && setHere(null)} ip={ip} fixed />
          <AllowAddressDialog cidr={ip} open={here.what === "allow"} onOpenChange={(o) => !o && setHere(null)} />
        </InstanceProvider>
      )}
    </Card>
  );
}
