import { useIsFetching, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Plus, RotateCw, ShieldBan, ShieldCheck, TriangleAlert } from "lucide-react";
import { Fragment, useMemo, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Skeleton, SkeletonRows } from "../../components/ui/skeleton";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, ikey, invalidateFor, useInstance, useListPath, type InstanceRef } from "../fleet/instance";
import { selectionRef, useFleetInstances, useLiveFleet, useLivePages, useLoadMore, useMergedList, useSelection, type ListInstance, type Tagged } from "../fleet/lists";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { instanceSetText } from "../fleet/notes";
import { instanceNames, instancesLabel, sumOf } from "../fleet/fleetGroup";
import { InstancesCell, useFleetGrouping, type FleetEntry } from "../fleet/FleetGrouping";
import { InstanceChooserButton, useInstanceSkip } from "../fleet/InstanceChooser";
import { hostsQuery, type Host } from "../hosts/api";
import { useCrowdSecStatus, type CrowdSecStatus } from "../settings/crowdsec";
import { useCrowdSecAnalytics } from "../crowdsec/api";
import {
  blockOrigin,
  blocksPageSize,
  pickBlocksPage,
  saveScannerSettings,
  scannerBlocksPageQuery,
  useForgetSuspect,
  useScannerBlocks,
  useScannerSettings,
  useScannerStatus,
  type ScannerBlock,
  type ScannerStatus,
  type ScannerSuspect,
} from "./api";
import { AllowButton } from "./AllowDialog";
import { UnblockButton } from "./UnblockButton";
import { AllowListTab } from "./AllowListTab";
import { invalidateBlockState } from "./invalidateBlockState";
import { BlockDialog } from "./BlockDialog";
import { CrowdSecTab } from "./CrowdSecTab";
import { IPCheck } from "./IPCheck";
import { useFleetRules, useScannerRules, type RulesView } from "../rules/api";
import { HoneypotList } from "../rules/HoneypotCard";
import { reasonLabel } from "../rules/model";
import { scannerOnBody } from "../rules/RulesPage";
import { ShareCard } from "../fleet/ShareCard";
import { ProfileLink } from "../threats/ProfileLink";
import { BlockEvidence } from "../threats/BlockEvidence";
import { originAt, originRef, originText } from "../threats/fleetOrigin";

type State = "active" | "released";
type Tab = State | "crowdsec" | "allow";

const pickBlocks = (b: unknown) => (b as { blocks?: ScannerBlock[] | null }).blocks ?? [];
const blockTime = (b: ScannerBlock) => Date.parse(b.created_at);

function Tile({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col justify-between px-3 py-3.5 sm:px-5 sm:py-4">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="mt-1 text-xl font-semibold tracking-tight tabular-nums sm:text-2xl">{children}</dd>
    </div>
  );
}

type Counts = Pick<ScannerStatus, "active_blocks" | "blocks_24h" | "tracked_ips">;

function Tiles({ status }: { status: Counts | undefined }) {
  const value = (n: number | undefined) => (n === undefined ? <Skeleton className="h-8 w-12" /> : formatNumber(n));
  return (
    <Card aria-label="Scanner blocker" className="overflow-hidden">
      <dl className="grid grid-cols-3 divide-x divide-line">
        <Tile label="Active blocks">{value(status?.active_blocks)}</Tile>
        <Tile label="Blocked in 24 h">{value(status?.blocks_24h)}</Tile>
        <Tile label="Addresses being watched">{value(status?.tracked_ips)}</Tile>
      </dl>
    </Card>
  );
}

/**
 * Shown while the blocker does not block automatically (turned off, or stored settings unreadable). off = the
 * instances whose blocker is off (a controller with All selected); absent = the current instance.
 */
/**
 * "Turn it on" of the scanner blocker of one instance, in place: keeps every rule and switches the blocker on
 * (settings:write). An instance that uses the fleet's rules gets a note instead: the controller decides there.
 */
function TurnOnScanner({ instance, name }: { instance: InstanceRef; name?: string }) {
  const can = useCan();
  const [pending, setPending] = useState(false);
  if (!can("settings:write", "*")) return null;
  const run = async () => {
    setPending(true);
    try {
      const saved = unwrap(await clientFor(instance).GET("/api/v1/settings/scanner"));
      const body = scannerOnBody(saved);
      if (!body) {
        toast({ title: "The fleet's rules apply here", description: "Turn the scanner blocker on under Rules on the controller.", tone: "danger" });
        return;
      }
      await saveScannerSettings(body, instance);
      toast({ title: "Scanner blocker turned on", description: name });
    } catch (e) {
      toast({ title: "Could not turn the scanner blocker on", description: toProblem(e).detail, tone: "danger" });
    } finally {
      setPending(false);
    }
  };
  return (
    <Button size="sm" variant="secondary" pending={pending} onClick={run}>
      {name ? `Turn it on for ${name}` : "Turn it on"}
    </Button>
  );
}

function OffBanner({ storedInvalid, off, total = 0 }: { storedInvalid: boolean; off?: { ref: InstanceRef; name: string }[]; total?: number }) {
  const listPath = useListPath();
  const panel = useInstance();
  if (off) {
    return (
      <div role="status" className="flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
        <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
        <div className="min-w-0">
          <p className="font-medium">Scanner blocker is off on {instanceSetText(off.map((i) => i.name), total)}</p>
          <p className="mt-0.5 text-[13px] text-muted">No address is blocked automatically there. Blocks you add by hand still work.</p>
          <div className="mt-2 flex flex-wrap gap-2">
            {off.map((i) => (
              <TurnOnScanner key={i.ref ?? "local"} instance={i.ref} name={off.length > 1 ? i.name : undefined} />
            ))}
          </div>
        </div>
      </div>
    );
  }
  return (
    <div role="status" className="flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
      <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
      <div className="min-w-0">
        <p className="font-medium">Scanner blocker is off</p>
        <p className="mt-0.5 text-[13px] text-muted">
          {storedInvalid
            ? "The stored scanner settings could not be read, so no address is blocked automatically until valid settings are saved."
            : "No address is blocked automatically. Blocks you add by hand still work."}{" "}
          {storedInvalid && (
            <Link to={listPath("/rules")} className="font-medium text-accent hover:underline">
              Check and save the rules
            </Link>
          )}
        </p>
        {!storedInvalid && (
          <div className="mt-2">
            <TurnOnScanner instance={panel} />
          </div>
        )}
      </div>
    </div>
  );
}

/** Host names of an address's requests; IDs of deleted hosts show as "Deleted host". */
function Hosts({ ids, hostNames, instance }: { ids: string[] | null; hostNames: Map<string, string> | null; instance: InstanceRef }) {
  if (!ids || ids.length === 0) return <span className="text-muted">–</span>;
  const names = ids.map((id) => hostNames?.get(scoped(instance, id)) ?? (hostNames ? "Deleted host" : id));
  const text = names.join(", ");
  return (
    <span className="block truncate" title={text}>
      {text}
    </span>
  );
}

/** Key of an object of one instance: IDs of two instances may be equal. */
function scoped(instance: InstanceRef, id: string): string {
  return `${instance ?? "local"}:${id}`;
}

function Patterns({ patterns }: { patterns: string[] | null }) {
  if (!patterns || patterns.length === 0) return <span className="font-sans text-muted">–</span>;
  return (
    <span className="block truncate" title={patterns.join("\n")}>
      {patterns.join(", ")}
    </span>
  );
}

function Ends({ b, state }: { b: ScannerBlock; state: State }) {
  if (state === "released" && b.released_at) {
    return b.released_by === "expired" ? (
      <span>Expired {formatDateTime(b.released_at)}</span>
    ) : (
      <span>
        Released {formatDateTime(b.released_at)}
        <span className="block text-xs text-muted">by {b.released_by === "allow_list" ? "Allow list" : b.released_by}</span>
      </span>
    );
  }
  if (b.expires_at) return <span title={formatDateTime(b.expires_at)}>{formatRelative(b.expires_at)}</span>;
  // A honeypot host that bans forever: its blocks have no end.
  if (/^(fleet:)?honeypot:/.test(b.reason)) return <span title="Until unblocked by hand">Permanent</span>;
  return <span className="text-muted">until unblocked</span>;
}

/** The honeypot hosts with their hits (Rules → Honeypot hosts has the switch); nothing while there is none. */
function Honeypots({ all }: { all: boolean }) {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const one = useScannerRules(!all);
  const many = useFleetRules(all);
  const views: Tagged<RulesView>[] = all ? (many.query.data ?? []) : one.data ? [{ ...one.data, _instance: inst, _instanceName: fleet.nameOf(inst) }] : [];
  if (!views.some((v) => (v.honeypots ?? []).length > 0)) return null;
  return (
    <section aria-labelledby="honeypots-title" className="space-y-2">
      <h2 id="honeypots-title" className="text-[15px] font-semibold">
        Honeypots
      </h2>
      <p className="text-[13px] text-muted">Any request to a honeypot domain bans the address at once on all instances. Its blocks show the reason Honeypot below.</p>
      <HoneypotList views={views} showInstance={all} />
    </section>
  );
}

/** One Local API and the instances that pull from it; addresses = what it blocks (the highest count of them). */
type LapiGroup = { names: string[]; addresses: number };

/**
 * Instances with CrowdSec on, grouped by their Local API (lapi_key of the CrowdSec analytics; unknown = the
 * instance alone, so nothing is ever added up twice). null while a key is not known for every instance.
 */
export function lapiGroups(on: { key: string | undefined; name: string; addresses: number }[]): LapiGroup[] | null {
  if (on.some((x) => x.key === undefined)) return null;
  const by = new Map<string, LapiGroup>();
  for (const x of on) {
    const g = by.get(x.key!);
    if (g) {
      g.names.push(x.name);
      g.addresses = Math.max(g.addresses, x.addresses);
    } else by.set(x.key!, { names: [x.name], addresses: x.addresses });
  }
  return [...by.values()];
}

const addrWord = (n: number) => (n === 1 ? "address" : "addresses");

/**
 * Shown while CrowdSec is on: its blocks are separate from the scanner's list. groups (a controller with All
 * selected): one entry per Local API; instances that share one see the same decisions, so their count is taken once.
 * perInstance = the counts per instance while the Local APIs are not known yet (then nothing is added up).
 */
function CrowdSecNote({ addresses, groups, perInstance }: { addresses?: number; groups?: LapiGroup[] | null; perInstance?: { name: string; addresses: number }[] }) {
  // The CrowdSec tab of this page, keeping the instance selection.
  const [sp] = useSearchParams();
  const crowdsecTab = new URLSearchParams(sp);
  crowdsecTab.set("state", "crowdsec");
  let text: string;
  if (groups && groups.length > 0) {
    const total = groups.reduce((n, g) => n + g.addresses, 0);
    const shared = groups.length === 1 && groups[0].names.length > 1;
    const parts = groups.map((g) => `${formatNumber(g.addresses)} on ${g.names.join(", ")}${g.names.length > 1 ? " (one shared Local API)" : ""}`);
    text = shared
      ? `CrowdSec blocks ${formatNumber(total)} more ${addrWord(total)}, the same on all ${groups[0].names.length} instances (${groups[0].names.join(", ")} share one Local API)`
      : groups.length === 1
        ? `CrowdSec blocks ${formatNumber(total)} more ${addrWord(total)}`
        : `CrowdSec blocks ${formatNumber(total)} more ${addrWord(total)}: ${parts.join("; ")}`;
  } else if (perInstance && perInstance.length > 1) {
    text = `CrowdSec blocks more addresses: ${perInstance.map((x) => `${x.name}: ${formatNumber(x.addresses)}`).join(", ")}`;
  } else {
    const n = addresses ?? perInstance?.[0]?.addresses ?? 0;
    text = `CrowdSec blocks ${formatNumber(n)} more ${addrWord(n)}`;
  }
  return (
    <p role="note" className="text-[13px] text-muted">
      {text}, separately from the scanner blocks.{" "}
      <Link to={{ search: crowdsecTab.toString() }} className="font-medium text-accent hover:underline">
        Show them
      </Link>
    </p>
  );
}

/** Whether CrowdSec is on per instance ("local" or the instance ID); instances without an answer are not listed. */
type CrowdSecOn = Map<string, boolean>;

type BlockRow = Tagged<ScannerBlock>;
type BlockEntry = FleetEntry<ScannerBlock>;

/** Unblock and Allow of one row: rights and the request follow the row's instance (InstanceProvider of the row). */
function BlockActions({ b, crowdsec, readOnly }: { b: BlockRow; crowdsec: boolean | null; readOnly: boolean }) {
  const can = useCan();
  // A fleet block is ended on this controller, so an offline instance does not stop it.
  if (readOnly && !b.fleet) return null;
  return (
    <span className="inline-flex gap-2">
      {can("scanner:write", "*") && <UnblockButton b={b} crowdsec={crowdsec} />}
      {can("settings:write", "*") && !readOnly && <AllowButton cidr={b.ip} />}
    </span>
  );
}

const crowdsecText = (c: { deleted: number; error?: string } | undefined) =>
  c ? (c.error ? c.error : `CrowdSec blocks removed: ${c.deleted}`) : undefined;

/**
 * Unblock and Allow of an address blocked on several instances: the user picks the instances (InstanceChooser), the
 * request runs on each through the fleet proxy. A fleet block is ended once on this controller (every instance).
 */
function MultiBlockActions({ e, readOnly }: { e: BlockEntry; readOnly: Set<string> }) {
  const can = useCan();
  const skipUnblock = useInstanceSkip("scanner:write", readOnly);
  const skipAllow = useInstanceSkip("settings:write", readOnly);
  const ip = e.row.ip;
  const refresh = () => void invalidateBlockState(e.rows.map((r) => r._instance));
  return (
    <span className="inline-flex gap-2">
      {can("scanner:write", "*") &&
        (e.row.fleet ? (
          <InstanceProvider value={e.row._instance}>
            <UnblockButton b={e.row} crowdsec={null} />
          </InstanceProvider>
        ) : (
          <InstanceChooserButton
            label="Unblock"
            ariaLabel={`Unblock ${ip}`}
            title={`Unblock ${ip}`}
            description="The chosen instances answer this address again from its next request on, and its scanner score starts from zero there. With the CrowdSec machine login, npme also removes the CrowdSec decisions of exactly this address."
            actionLabel="Unblock"
            targets={e.rows.map((r) => ({ ref: r._instance, name: r._instanceName, row: r, skip: skipUnblock(r._instance) }))}
            run={async (row, client) => crowdsecText(unwrap(await client.DELETE("/api/v1/scanner/blocks/{id}", { params: { path: { id: row.id } } })).crowdsec)}
            onFinished={refresh}
          />
        ))}
      {can("settings:write", "*") && (
        <InstanceChooserButton
          label="Allow"
          ariaLabel={`Allow ${ip}`}
          title={`Allow ${ip}`}
          description="Adds the address to the allow list of each chosen instance: npme never blocks or limits it there and releases its blocks at once. To allow it on every instance, also on instances added later, use the fleet allow list (Allow list tab)."
          actionLabel="Allow"
          targets={e.rows.map((r) => ({ ref: r._instance, name: r._instanceName, row: r, skip: skipAllow(r._instance) }))}
          run={async (row, client) => {
            const r = unwrap(await client.POST("/api/v1/scanner/allow-list", { body: { cidr: row.ip } }));
            return r.added ? crowdsecText(r.crowdsec) : "already allowed";
          }}
          onFinished={refresh}
        />
      )}
    </span>
  );
}

/** The reason of a block as text ("Manual", "Rule: Host sweep", "Honeypot: vpn-…", "Fleet: manual"). */
function reasonText(b: Pick<ScannerBlock, "reason" | "fleet">): string {
  const inner = b.fleet ? b.reason.replace(/^fleet:/, "") : b.reason;
  return b.fleet && !inner.startsWith("honeypot:") ? reasonLabel(inner === "manual" ? "manual" : `rule:${inner}`) : reasonLabel(inner);
}

/** Where a block comes from, for the Source filter: scanner rules, by hand, the fleet, a honeypot. */
function sourcesOf(b: Pick<ScannerBlock, "reason" | "fleet">): string[] {
  const inner = b.reason.replace(/^fleet:/, "");
  const out: string[] = [];
  if (b.fleet) out.push("fleet");
  if (inner.startsWith("honeypot:")) out.push("honeypot");
  else if (!b.fleet) out.push(inner === "manual" ? "manual" : "scanner");
  return out;
}

const sourceOptions = [
  { value: "scanner", label: "Scanner rules" },
  { value: "manual", label: "By hand" },
  { value: "fleet", label: "Fleet" },
  { value: "honeypot", label: "Honeypot" },
];

/** The reason badges of a block: "Fleet" for a fleet copy, then the reason ("Manual", "Rule: Host sweep", …). */
function ReasonBadges({ b }: { b: ScannerBlock }) {
  return (
    <span className="mt-1 flex flex-wrap gap-1">
      {b.fleet && (
        <Badge tone="accent" title="A fleet block: it applies on every instance of the fleet and ends on the fleet controller.">
          Fleet
        </Badge>
      )}
      <Badge tone={blockOrigin(b).auto ? "warn" : "neutral"} title={b.reason}>
        {reasonText(b)}
      </Badge>
    </span>
  );
}

/** Host names of the rows of an entry (every instance's hosts), without repeats. */
function entryHosts(e: BlockEntry, hostNames: Map<string, string> | null): string[] {
  const names = new Set<string>();
  for (const r of e.rows) for (const id of r.host_ids ?? []) names.add(hostNames?.get(scoped(r._instance, id)) ?? (hostNames ? "Deleted host" : id));
  return [...names];
}

/** The row of an entry that was blocked first (its time is the entry's "Blocked"). */
const firstBlocked = (e: BlockEntry) => e.rows.reduce((a, r) => (blockTime(r) < blockTime(a) ? r : a), e.row);
const earliest = (e: BlockEntry) => blockTime(firstBlocked(e));
/** The origin a fleet copy of the entry carries (the instance that made the fleet block); undefined for copies made before. */
const copyOrigin = (e: BlockEntry) => (e.row.fleet ? e.rows.find((r) => r.origin)?.origin : undefined);

/** Same block on several instances: the same address with the same reason. */
const blockKey = (b: ScannerBlock) => `${b.ip}|${b.reason}`;

function BlocksTable({
  blocks,
  instances,
  state,
  canWrite,
  hostNames,
  crowdsec,
  showInstance,
  readOnlyInstances,
}: {
  blocks: BlockRow[];
  /** The instance states of the list (fleet grouping counts them); null without a fleet. */
  instances: ListInstance[] | null;
  state: State;
  canWrite: boolean;
  hostNames: Map<string, string> | null;
  /** Whether CrowdSec is on: one value for every row, or per instance (rows of several instances; missing = not known). */
  crowdsec: boolean | null | CrowdSecOn;
  /** The Instance column (a controller with All selected). */
  showInstance: boolean;
  /** Instances that cannot take a change now (offline, other version). */
  readOnlyInstances: Set<string>;
}) {
  const can = useCan();
  const actions = state === "active" && (canWrite || can("settings:write", "*"));
  const g = useFleetGrouping(blocks, blockKey, instances);
  const table = useDataTable(g.entries, {
    search: (e) => [e.row.ip, reasonText(e.row), e.row.note, e.row.created_by, e.row.patterns ?? [], entryHosts(e, hostNames), instanceNames(e)],
    filters: [
      { key: "source", label: "Source", value: (e) => sourcesOf(e.row), options: sourceOptions, kind: "chips" },
      { key: "reason", label: "Reason", value: (e) => reasonText(e.row) },
      ...(showInstance ? [g.instanceFilter] : []),
    ],
    sorts: {
      ip: (e) => e.row.ip,
      instance: (e) => (e.all ? "" : instancesLabel(e, g.total)),
      hits: { value: (e) => sumOf(e, (r) => r.hits), desc: true },
      created: { value: earliest, desc: true },
      ends: { value: (e) => (state === "released" ? e.row.released_at : e.row.expires_at), desc: state === "released" },
    },
    groups: [
      { key: "reason", label: "Group by reason", value: (e) => reasonText(e.row) },
      { key: "source", label: "Group by source", value: (e) => sourceOptions.find((o) => o.value === sourcesOf(e.row)[0])?.label ?? "Other", last: ["Other"] },
      ...(showInstance ? [g.instanceGroup] : []),
    ],
    initial: { sort: { key: state === "released" ? "ends" : "created", dir: "desc" } },
    url: true,
  });
  const cols = 6 + (showInstance ? 1 : 0) + (actions ? 1 : 0);
  const fleet = useFleetInstances();
  const [open, setOpen] = useState<Set<string>>(() => new Set());
  const toggle = (k: string) =>
    setOpen((o) => {
      const n = new Set(o);
      if (!n.delete(k)) n.add(k);
      return n;
    });
  /**
   * The instance whose traffic made the block (its requests are there): a block's own instance; for a fleet copy its
   * origin (All for a block an admin made); for a copy made before npme carried the origin the instance that holds the
   * same address as its own block made within 2 minutes (the one that reported it); else undefined = All (an entry of
   * several instances).
   */
  const originOf = (e: BlockEntry): InstanceRef | undefined => {
    const b = e.row;
    if (!b.fleet) return e.rows.length === 1 ? b._instance : undefined;
    const o = copyOrigin(e);
    if (o) return b.reason === "fleet:manual" ? undefined : originRef(o, fleet);
    const at = earliest(e);
    const own = blocks.find((x) => !x.fleet && x.ip === b.ip && Math.abs(blockTime(x) - at) <= 120_000);
    return own ? own._instance : undefined;
  };
  /** Who made a fleet block: "Blocked by <origin> for the fleet", or by an admin of the controller. */
  const fleetOrigin = (e: BlockEntry): string | null => {
    const b = e.row;
    if (!b.fleet) return null;
    if (b.reason === "fleet:manual") return `Blocked for the fleet by ${b.created_by && b.created_by !== "auto" ? b.created_by : "an admin"} on the controller`;
    const o = copyOrigin(e);
    if (o) return originText(o, fleet);
    const origin = originOf(e);
    return origin === undefined ? "Reported for the fleet by an instance" : `Blocked by ${fleet.nameOf(origin)} for the fleet`;
  };
  return (
    <>
      <DataTableToolbar table={table} label="Search blocks" placeholder="Search address, reason, pattern, host or note" />
      {table.empty ? (
        <NoMatch table={table} what="blocks" />
      ) : (
        <Table>
          <THead>
            <tr>
              <SortTH table={table} sortKey="ip">
                IP address
              </SortTH>
              {showInstance && (
                <SortTH table={table} sortKey="instance">
                  Instance
                </SortTH>
              )}
              <TH className="hidden md:table-cell">Patterns</TH>
              <TH className="hidden lg:table-cell">Hosts</TH>
              <SortTH table={table} sortKey="hits" className="hidden text-right sm:table-cell">
                Hits
              </SortTH>
              <SortTH table={table} sortKey="created" className="hidden sm:table-cell">
                Blocked
              </SortTH>
              <SortTH table={table} sortKey="ends">
                {state === "active" ? "Expires" : "Released"}
              </SortTH>
              <TH className="hidden xl:table-cell">Note</TH>
              {actions && (
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              )}
            </tr>
          </THead>
          <TBody>
            <DataTableRows
              table={table}
              colSpan={cols}
              row={(e) => {
                const b = e.row;
                const hits = sumOf(e, (r) => r.hits);
                const hosts = entryHosts(e, hostNames);
                const key = e.rows.length === 1 ? scoped(b._instance, b.id) : `group:${e.key}`;
                const origin = originOf(e);
                const madeBy = fleetOrigin(e);
                const expanded = open.has(key);
                const evidenceId = `evidence-${key}`;
                return (
                  <Fragment key={key}>
                  <TR>
                    <TD className="max-w-48 sm:max-w-64">
                      <span className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => toggle(key)}
                          aria-expanded={expanded}
                          aria-controls={evidenceId}
                          aria-label={`Requests that led to the block of ${b.ip}`}
                          title="Show the requests that led to this block"
                          className="grid size-5 shrink-0 place-items-center rounded text-muted hover:bg-raised hover:text-ink"
                        >
                          {expanded ? <ChevronDown className="size-4" aria-hidden /> : <ChevronRight className="size-4" aria-hidden />}
                        </button>
                        {/* Traffic of the address is on the block's origin (a fleet copy's instance has none): the origin, else All. */}
                        <ProfileLink ip={b.ip} instance={origin} className="block min-w-0 truncate font-mono text-[13px]" title={`${b.ip}: address profile`} />
                      </span>
                      <ReasonBadges b={b} />
                      {madeBy && <span className="mt-0.5 block text-xs text-muted">{madeBy}</span>}
                    </TD>
                    {showInstance && (
                      <TD className="max-w-40">
                        <InstancesCell entry={e} total={g.total} />
                      </TD>
                    )}
                    <TD className="hidden max-w-56 font-mono text-[13px] md:table-cell">
                      <Patterns patterns={b.patterns} />
                    </TD>
                    <TD className="hidden max-w-48 text-[13px] lg:table-cell">
                      {hosts.length === 0 ? (
                        <span className="text-muted">–</span>
                      ) : (
                        <span className="block truncate" title={hosts.join(", ")}>
                          {hosts.join(", ")}
                        </span>
                      )}
                    </TD>
                    <TD className="hidden text-right text-[13px] tabular-nums sm:table-cell">{hits ? formatNumber(hits) : <span className="text-muted">–</span>}</TD>
                    <TD className="hidden text-[13px] whitespace-nowrap sm:table-cell">
                      {formatDateTime(firstBlocked(e).created_at)}
                      {b.created_by !== "auto" && <span className="block text-xs text-muted">by {b.created_by}</span>}
                    </TD>
                    <TD className="text-[13px] whitespace-nowrap">
                      <Ends b={b} state={state} />
                    </TD>
                    <TD className="hidden max-w-56 text-[13px] xl:table-cell">
                      {b.note ? (
                        <span className="block truncate" title={b.note}>
                          {b.note}
                        </span>
                      ) : (
                        <span className="text-muted">–</span>
                      )}
                    </TD>
                    {actions && (
                      <TD className="text-right whitespace-nowrap">
                        {e.rows.length > 1 ? (
                          <MultiBlockActions e={e} readOnly={readOnlyInstances} />
                        ) : (
                          <InstanceProvider value={b._instance}>
                            <BlockActions b={b} crowdsec={crowdsec instanceof Map ? (crowdsec.get(b._instance ?? "local") ?? null) : crowdsec} readOnly={readOnlyInstances.has(b._instance ?? "local")} />
                          </InstanceProvider>
                        )}
                      </TD>
                    )}
                  </TR>
                  {expanded && (
                    <tr id={evidenceId}>
                      <td colSpan={cols} className="bg-raised/30 px-3 py-3">
                        <BlockEvidence ip={b.ip} at={originAt(copyOrigin(e)) || earliest(e)} origin={origin} compact />
                      </td>
                    </tr>
                  )}
                  </Fragment>
                );
              }}
            />
          </TBody>
        </Table>
      )}
    </>
  );
}

const noBlocks = (state: State) =>
  state === "active" ? (
    <EmptyState
      icon={<ShieldCheck />}
      title="No blocked addresses"
      description="An address is blocked when the blocking rules count enough hits (see Rules), or when you block it by hand."
    />
  ) : (
    <EmptyState icon={<ShieldBan />} title="No released blocks" description="Unblocked and expired blocks are kept here for 90 days." />
  );

/** Blocks of the current instance, newest first with "Load more" (paged through the instance's own API). */
function BlockList({ state, canWrite, hostNames, crowdsec }: { state: State; canWrite: boolean; hostNames: Map<string, string> | null; crowdsec: boolean }) {
  const inst = useInstance();
  const name = useFleetInstances().nameOf(inst);
  const blocks = useScannerBlocks(state);
  const list = blocks.data?.pages.flatMap((p) => p.blocks) ?? [];
  if (blocks.isPending) return <SkeletonRows rows={4} />;
  if (blocks.isError && !blocks.data) {
    return (
      <div className="space-y-3">
        <ProblemAlert problem={toProblem(blocks.error)} />
        <Button variant="secondary" size="sm" onClick={() => blocks.refetch()} pending={blocks.isFetching}>
          <RotateCw aria-hidden />
          Try again
        </Button>
      </div>
    );
  }
  if (list.length === 0) return noBlocks(state);
  return (
    <>
      <BlocksTable
        blocks={list.map((b) => ({ ...b, _instance: inst, _instanceName: name }))}
        instances={null}
        state={state}
        canWrite={canWrite}
        hostNames={hostNames}
        crowdsec={crowdsec}
        showInstance={false}
        readOnlyInstances={new Set()}
      />
      <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted">
        <span>
          {formatNumber(list.length)} {list.length === 1 ? "block" : "blocks"}
        </span>
        {blocks.hasNextPage ? (
          <Button variant="secondary" size="sm" onClick={() => blocks.fetchNextPage()} pending={blocks.isFetchingNextPage}>
            Load more
          </Button>
        ) : (
          list.length > 1 && <span>No older blocks.</span>
        )}
      </div>
      {blocks.isFetchNextPageError && <ProblemAlert className="mt-3" problem={toProblem(blocks.error)} />}
    </>
  );
}

function Retry({ error, retry, pending }: { error: Error; retry: () => void; pending: boolean }) {
  return (
    <div className="space-y-3">
      <ProblemAlert problem={toProblem(error)} />
      <Button variant="secondary" size="sm" onClick={retry} pending={pending}>
        <RotateCw aria-hidden />
        Try again
      </Button>
    </div>
  );
}

/** Instances of loaded pages that failed (the banner of the first page names offline ones already). */
const failed = (instances: ListInstance[] | null) => (instances ? instances.filter((i) => i.error) : null);

/**
 * Active blocks of every instance: the newest 500 of each from the fleet cache, then "Load more" asks the instances
 * that have more (live, from each one's next_cursor of the cached page). Rows are newest first over all instances.
 */
function AllInstancesBlocks({ canWrite, hostNames, crowdsec }: { canWrite: boolean; hostNames: Map<string, string> | null; crowdsec: CrowdSecOn }) {
  const { query, instances } = useMergedList({ op: "list-scanner-blocks", local: scannerBlocksPageQuery, pick: pickBlocksPage });
  const readOnlyInstances = useReadOnlyInstances(instances);
  const pages = query.data;
  const first = useMemo(
    () => (pages ?? []).flatMap((p) => p.blocks.map((b) => ({ ...b, _instance: p._instance, _instanceName: p._instanceName }))),
    [pages],
  );
  const start = useMemo(() => Object.fromEntries((pages ?? []).filter((p) => p.next_cursor).map((p) => [p._instance ?? "local", p.next_cursor])), [pages]);
  const more = useLoadMore<ScannerBlock>("list-scanner-blocks", start, { state: "active", limit: String(blocksPageSize) }, pickBlocks, blockTime, {
    key: qk.scannerBlocks({ state: "active", more: "1" }),
  });
  const list: Tagged<ScannerBlock>[] = useMemo(() => {
    // A block can be in both while the cached page moves (a new block pushes its last row into the next page).
    const seen = new Set<string>();
    return [...first, ...more.items]
      .filter((b) => {
        const k = scoped(b._instance, b.id);
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
      })
      .sort((a, b) => blockTime(b) - blockTime(a));
  }, [first, more.items]);
  if (query.isPending) return <SkeletonRows rows={4} />;
  if (query.isError && !query.data) return <Retry error={query.error} retry={() => query.refetch()} pending={query.isFetching} />;
  return (
    <>
      <InstanceBanners instances={instances} what="blocked addresses" />
      <InstanceBanners instances={failed(more.instances)} what="older blocks" />
      {list.length === 0 ? (
        noBlocks("active")
      ) : (
        <>
          <BlocksTable blocks={list} instances={instances} state="active" canWrite={canWrite} hostNames={hostNames} crowdsec={crowdsec} showInstance readOnlyInstances={readOnlyInstances} />
          <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted">
            <span>
              {formatNumber(list.length)} {list.length === 1 ? "block" : "blocks"}
            </span>
            {more.hasMore ? (
              <Button variant="secondary" size="sm" onClick={more.loadMore} pending={more.pending}>
                Load more
              </Button>
            ) : (
              list.length > 1 && <span>No older blocks.</span>
            )}
          </div>
          {more.error && <ProblemAlert className="mt-3" problem={toProblem(more.error)} />}
        </>
      )}
    </>
  );
}

/** Released blocks of every instance (live), newest first, with "Load more". */
function AllInstancesHistory({ hostNames }: { hostNames: Map<string, string> | null }) {
  const live = useLivePages<ScannerBlock>("list-scanner-blocks", { state: "released", limit: String(blocksPageSize) }, pickBlocks, blockTime, {
    key: qk.scannerBlocks({ state: "released" }),
    // After "Load more" the list stays as loaded (no refetch of every page every 30 s).
    refetchInterval: (n) => (n > 1 ? false : 30_000),
  });
  const q = live.query;
  if (q.isPending) return <SkeletonRows rows={4} />;
  if (q.isError && !q.data) return <Retry error={q.error} retry={() => q.refetch()} pending={q.isFetching} />;
  const list = live.items;
  return (
    <>
      <InstanceBanners instances={live.instances} what="released blocks" />
      {list.length === 0 ? (
        noBlocks("released")
      ) : (
        <>
          <BlocksTable blocks={list} instances={live.instances} state="released" canWrite={false} hostNames={hostNames} crowdsec={null} showInstance readOnlyInstances={new Set()} />
          <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted">
            <span>
              {formatNumber(list.length)} {list.length === 1 ? "block" : "blocks"}
            </span>
            {live.hasMore ? (
              <Button variant="secondary" size="sm" onClick={live.loadMore} pending={live.loadingMore}>
                Load more
              </Button>
            ) : (
              list.length > 1 && <span>No older blocks.</span>
            )}
          </div>
          {q.isFetchNextPageError && <ProblemAlert className="mt-3" problem={toProblem(q.error)} />}
        </>
      )}
    </>
  );
}

/** Hits of a watched address against the threshold of its instance (surrounding provider). */
function SuspectHits({ s }: { s: ScannerSuspect }) {
  const settings = useScannerSettings();
  const threshold = settings.data?.threshold;
  const notFoundThreshold = settings.data?.not_found_threshold ?? 0;
  return (
    <>
      {formatNumber(s.hits)}
      {threshold !== undefined && <span className="text-muted"> of {formatNumber(threshold)}</span>}
      {notFoundThreshold > 0 && s.not_found > 0 && (
        <span className="block text-xs text-muted">
          {formatNumber(s.not_found)} of {formatNumber(notFoundThreshold)} not found
        </span>
      )}
    </>
  );
}

/** "Remove" of a watched address on its instance (surrounding provider): its score starts at zero again. */
function ForgetButton({ ip }: { ip: string }) {
  const forget = useForgetSuspect();
  return (
    <Button
      variant="secondary"
      size="sm"
      aria-label={`Remove ${ip} from the watch list`}
      title="Forget the address's score; it starts at zero with its next hit. It is not allowed."
      pending={forget.isPending}
      onClick={() =>
        forget.mutate(ip, {
          onSuccess: () => toast({ title: "Removed from the watch list", description: ip }),
          onError: (e) => toast({ title: "Could not remove the address", description: toProblem(e).detail, tone: "danger" }),
        })
      }
    >
      Remove
    </Button>
  );
}

type SuspectRow = Tagged<ScannerSuspect>;

const hostNamesOf = (ids: string[] | null, hostNames: Map<string, string> | null, instance: InstanceRef) =>
  (ids ?? []).map((id) => hostNames?.get(scoped(instance, id)) ?? (hostNames ? "Deleted host" : id));

/** The watched addresses with search, sort and (several instances) an Instance filter and grouping. */
function WatchingTable({
  suspects,
  canWrite,
  hostNames,
  showInstance,
  readOnlyInstances,
  onBlock,
}: {
  suspects: SuspectRow[];
  canWrite: boolean;
  hostNames: Map<string, string> | null;
  showInstance: boolean;
  readOnlyInstances: Set<string>;
  onBlock: (ip: string, instance: InstanceRef) => void;
}) {
  const table = useDataTable(suspects, {
    search: (s) => [s.ip, s.patterns ?? [], hostNamesOf(s.host_ids, hostNames, s._instance), s._instanceName],
    filters: showInstance ? [{ key: "instance", label: "Instance", value: (s) => s._instance ?? "local", labelOf: (k) => suspects.find((s) => (s._instance ?? "local") === k)?._instanceName ?? k }] : [],
    sorts: {
      ip: (s) => s.ip,
      instance: (s) => s._instanceName,
      hits: { value: (s) => s.hits, desc: true },
      last: { value: (s) => Date.parse(s.last_hit), desc: true },
    },
    groups: showInstance ? [{ key: "instance", label: "Group by instance", value: (s) => ({ key: s._instance ?? "local", name: s._instanceName }) }] : [],
    initial: { sort: { key: "hits", dir: "desc" } },
    url: "w.",
  });
  return (
    <>
      <DataTableToolbar table={table} label="Search watched addresses" placeholder="Search address, pattern or host" />
      {table.empty ? (
        <NoMatch table={table} what="watched addresses" />
      ) : (
        <Table>
          <THead>
            <tr>
              <SortTH table={table} sortKey="ip">
                IP address
              </SortTH>
              {showInstance && (
                <SortTH table={table} sortKey="instance">
                  Instance
                </SortTH>
              )}
              <SortTH table={table} sortKey="hits">
                Hits
              </SortTH>
              <TH className="hidden md:table-cell">Patterns</TH>
              <TH className="hidden lg:table-cell">Hosts</TH>
              <SortTH table={table} sortKey="last" className="hidden sm:table-cell">
                Last hit
              </SortTH>
              {canWrite && (
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              )}
            </tr>
          </THead>
          <TBody>
            <DataTableRows
              table={table}
              colSpan={5 + (showInstance ? 1 : 0) + (canWrite ? 1 : 0)}
              row={(s) => (
                <TR key={scoped(s._instance, s.ip)}>
                  <TD className="max-w-48 font-mono text-[13px] sm:max-w-64">
                    <ProfileLink ip={s.ip} instance={s._instance} className="block truncate" title={`${s.ip}: address profile`} />
                  </TD>
                  {showInstance && (
                    <TD className="max-w-32">
                      <span className="block truncate text-[13px]">{s._instanceName}</span>
                    </TD>
                  )}
                  <TD className="text-[13px] whitespace-nowrap tabular-nums">
                    <InstanceProvider value={s._instance}>
                      <SuspectHits s={s} />
                    </InstanceProvider>
                  </TD>
                  <TD className="hidden max-w-56 font-mono text-[13px] md:table-cell">
                    <Patterns patterns={s.patterns} />
                  </TD>
                  <TD className="hidden max-w-48 text-[13px] lg:table-cell">
                    <Hosts ids={s.host_ids} hostNames={hostNames} instance={s._instance} />
                  </TD>
                  <TD className="hidden text-[13px] whitespace-nowrap sm:table-cell" title={formatDateTime(s.last_hit)}>
                    {formatRelative(s.last_hit)}
                  </TD>
                  {canWrite && (
                    <TD className="text-right whitespace-nowrap">
                      {!readOnlyInstances.has(s._instance ?? "local") && (
                        <span className="inline-flex gap-2">
                          <Button variant="secondary" size="sm" aria-label={`Block ${s.ip} now`} onClick={() => onBlock(s.ip, s._instance)}>
                            Block now
                          </Button>
                          <InstanceProvider value={s._instance}>
                            <ForgetButton ip={s.ip} />
                          </InstanceProvider>
                        </span>
                      )}
                    </TD>
                  )}
                </TR>
              )}
            />
          </TBody>
        </Table>
      )}
    </>
  );
}

/** Addresses scored below the threshold: how close each is, "Block now" and "Remove" (on the row's instance). */
function Watching({
  suspects,
  canWrite,
  hostNames,
  showInstance,
  readOnlyInstances,
  onBlock,
}: {
  suspects: SuspectRow[];
  canWrite: boolean;
  hostNames: Map<string, string> | null;
  showInstance: boolean;
  readOnlyInstances: Set<string>;
  onBlock: (ip: string, instance: InstanceRef) => void;
}) {
  return (
    <section aria-labelledby="watching-title">
      <h2 id="watching-title" className="text-[15px] font-semibold">
        Watching
      </h2>
      <p className="mt-0.5 mb-3 max-w-prose text-sm text-muted">
        Addresses that asked for scanner paths in the scoring window, but not often enough to be blocked yet.
      </p>
      {suspects.length === 0 ? (
        <p className="rounded-xl border border-dashed border-line px-4 py-6 text-center text-sm text-muted">No address is being watched right now.</p>
      ) : (
        <WatchingTable suspects={suspects} canWrite={canWrite} hostNames={hostNames} showInstance={showInstance} readOnlyInstances={readOnlyInstances} onBlock={onBlock} />
      )}
    </section>
  );
}

const tabs: { value: Tab; label: string }[] = [
  { value: "active", label: "Active" },
  { value: "released", label: "History" },
  { value: "crowdsec", label: "CrowdSec" },
  { value: "allow", label: "Allow list" },
];

const tabValues = new Set<string>(tabs.map((t) => t.value));

const pickStatus = (b: unknown) => [b as ScannerStatus];
const pickCrowdSec = (b: unknown) => [b as CrowdSecStatus];

/** /blocked-ips: blocks of the scanner blocker and by hand, the addresses close to a block, CrowdSec and the allow list. */
export function BlockedIPsPage() {
  const fleet = useFleetInstances();
  const selection = useSelection();
  // One instance selected: everything works on it. All on a controller: every list and count covers every instance.
  const ref = selectionRef(selection.value);
  return (
    <InstanceProvider value={ref ?? null}>
      <BlockedIPs all={fleet.isController && ref === undefined} />
    </InstanceProvider>
  );
}

function BlockedIPs({ all }: { all: boolean }) {
  const can = useCan();
  const listPath = useListPath();
  const panel = useInstance();
  const allowed = can("logs:read", "*");
  const canWrite = can("scanner:write", "*");
  const [sp, setSp] = useSearchParams();
  const raw = sp.get("state") ?? "";
  const tab: Tab = tabValues.has(raw) ? (raw as Tab) : "active";
  // One instance: its own status and settings. All: the status of every instance (live), summed.
  const status = useScannerStatus(allowed && !all);
  const settings = useScannerSettings(allowed && !all);
  const crowdsec = useCrowdSecStatus(allowed && !all);
  const allStatus = useLiveFleet<ScannerStatus>("get-scanner-status", {}, pickStatus, { key: qk.scannerStatus, refetchInterval: 30_000, enabled: allowed && all });
  const allCrowdSec = useLiveFleet<CrowdSecStatus>("get-crowdsec-status", {}, pickCrowdSec, {
    key: qk.crowdsecStatus,
    refetchInterval: 15_000,
    enabled: allowed && all,
  });
  const crowdsecOn = crowdsec.data !== undefined && crowdsec.data.state !== "off";
  const allCrowdSecData = allCrowdSec.query.data;
  // The Local API of each instance (lapi_key; "" = none), so instances that share one are counted once.
  const csAnalytics = useCrowdSecAnalytics("24h", allowed && all);
  const lapiKeys = useMemo(
    () => new Map((csAnalytics.query.data ?? []).map((a) => [a._instance ?? "local", a.lapi_key || `instance:${a._instance ?? "local"}`])),
    [csAnalytics.query.data],
  );
  // All: CrowdSec per instance. on = the instances with CrowdSec on, off = those with it off (unknown ones in neither).
  const cs = useMemo(() => {
    const list = allCrowdSecData ?? [];
    const on = list.filter((x) => x.state !== "off");
    return {
      byInstance: new Map(list.map((x) => [x._instance ?? "local", x.state !== "off"])) as CrowdSecOn,
      on,
      off: list.filter((x) => x.state === "off").map((x) => ({ ref: x._instance, name: x._instanceName })),
      addresses: on.reduce((n, x) => n + x.addresses, 0),
    };
  }, [allCrowdSecData]);
  const allData = allStatus.query.data;
  const statuses: Tagged<ScannerStatus>[] | undefined = useMemo(
    () => (all ? allData : status.data && [{ ...status.data, _instance: panel, _instanceName: "" }]),
    [all, allData, status.data, panel],
  );
  const statusError = all ? allStatus.query.error : status.error;
  const counts: Counts | undefined = useMemo(
    () =>
      statuses && {
        active_blocks: statuses.reduce((n, x) => n + x.active_blocks, 0),
        blocks_24h: statuses.reduce((n, x) => n + x.blocks_24h, 0),
        tracked_ips: statuses.reduce((n, x) => n + x.tracked_ips, 0),
      },
    [statuses],
  );
  const suspects: SuspectRow[] = useMemo(
    () =>
      (statuses ?? [])
        .flatMap((x) => (x.suspects ?? []).map((sus) => ({ ...sus, _instance: x._instance, _instanceName: x._instanceName })))
        .sort((a, b) => b.hits - a.hits),
    [statuses],
  );
  const readOnlyInstances = useReadOnlyInstances(all ? allStatus.instances : null);
  // Host names of every instance by instance and ID (the rows of every instance look them up).
  const { query: hostList } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
    enabled: can("hosts:read"),
  });
  const hostNames = useMemo(() => (hostList.data ? new Map(hostList.data.map((h) => [scoped(h._instance, h.id), h.name])) : null), [hostList.data]);
  const [blocking, setBlocking] = useState<{ ip: string; instance: InstanceRef } | null>(null);
  const qc = useQueryClient();
  const fetchingPanel = useIsFetching({ queryKey: ikey(panel, qk.scanner) });
  const fetchingMerged = useIsFetching({ queryKey: qk.scanner });
  const fetching = fetchingPanel + fetchingMerged > 0;

  const header = (
    <PageHeader
      title="Blocked IPs"
      description={
        <>
          Addresses the blocking rules catch (see Rules) or that you block by hand are blocked on all hosts except the admin host. nginx closes their connections without an answer, or answers with the page you choose in{" "}
          <Link to={listPath("/rules#responses")} className="font-medium text-accent hover:underline">
            Rules → Responses
          </Link>
          .
        </>
      }
      actions={
        allowed &&
        canWrite && (
          <Button onClick={() => setBlocking({ ip: "", instance: panel })}>
            <Plus aria-hidden />
            Block IP
          </Button>
        )
      }
    />
  );
  if (!allowed) {
    return (
      <>
        {header}
        <EmptyState icon={<ShieldBan />} title="No access to blocked IPs" description="Your account or token needs the logs:read permission on all resources." />
      </>
    );
  }

  const off = all ? (statuses ?? []).filter((x) => !x.enabled).map((x) => ({ ref: x._instance, name: x._instanceName })) : [];
  return (
    <>
      {header}
      <div className="space-y-6">
        {all && <InstanceBanners instances={allStatus.instances} what="the scanner status" />}
        {statusError && !statuses ? (
          <ProblemAlert problem={toProblem(statusError)} />
        ) : (
          <>
            {all ? off.length > 0 && <OffBanner storedInvalid={false} off={off} total={(statuses ?? []).length} /> : status.data && !status.data.enabled && <OffBanner storedInvalid={settings.data?.stored_invalid ?? false} />}
            <Tiles status={counts} />
          </>
        )}
        {!all && crowdsecOn && <CrowdSecNote addresses={crowdsec.data?.addresses ?? 0} />}
        {all && cs.on.length > 0 && (
          <CrowdSecNote
            groups={lapiGroups(cs.on.map((x) => ({ key: lapiKeys.get(x._instance ?? "local"), name: x._instanceName, addresses: x.addresses })))}
            perInstance={cs.on.map((x) => ({ name: x._instanceName, addresses: x.addresses }))}
          />
        )}
        <IPCheck />
        <Honeypots all={all} />
        <section aria-label="Blocks">
          <div className="mb-4 flex items-center gap-2">
            <Tabs value={tab} onValueChange={(v) => setSp((p) => { const n = new URLSearchParams(p); if (v === "active") n.delete("state"); else n.set("state", v); return n; }, { replace: true })}>
              <TabsList aria-label="Blocks">
                {tabs.map((t) => (
                  <TabsTrigger key={t.value} value={t.value}>
                    {t.label}
                  </TabsTrigger>
                ))}
              </TabsList>
            </Tabs>
            <Button
              variant="ghost"
              size="icon"
              className="ml-auto"
              aria-label="Refresh now"
              title="Refresh now"
              onClick={() => {
                void invalidateFor(panel, qk.scanner);
                void qc.invalidateQueries({ queryKey: qk.scanner });
                void invalidateFor(panel, ["crowdsec"]);
              }}
            >
              <RotateCw className={fetching ? "animate-spin" : undefined} aria-hidden />
            </Button>
          </div>
          {tab === "crowdsec" ? (
            <CrowdSecTab on={crowdsecOn} all={all} off={allCrowdSecData ? cs.off : undefined} allOff={!!allCrowdSecData && allCrowdSecData.length > 0 && cs.on.length === 0} />
          ) : tab === "allow" ? (
            <AllowListTab />
          ) : all && tab === "active" ? (
            <>
              <AllInstancesBlocks canWrite={canWrite} hostNames={hostNames} crowdsec={cs.byInstance} />
              <div className="mt-6">
                <ShareCard kind="fleet_blocks" id="fleet_blocks" title="Share the fleet blocks" />
              </div>
            </>
          ) : all ? (
            <AllInstancesHistory hostNames={hostNames} />
          ) : (
            <BlockList key={tab} state={tab} canWrite={canWrite} hostNames={hostNames} crowdsec={crowdsecOn} />
          )}
        </section>
        {statuses && (
          <Watching
            suspects={suspects}
            canWrite={canWrite}
            hostNames={hostNames}
            showInstance={all}
            readOnlyInstances={readOnlyInstances}
            onBlock={(ip, instance) => setBlocking({ ip, instance })}
          />
        )}
      </div>
      <InstanceProvider value={blocking?.instance ?? panel}>
        <BlockDialog open={blocking !== null} onOpenChange={(o) => !o && setBlocking(null)} ip={blocking?.ip ?? ""} />
      </InstanceProvider>
    </>
  );
}
