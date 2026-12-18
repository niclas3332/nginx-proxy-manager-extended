import { useIsFetching, useQueryClient } from "@tanstack/react-query";
import { Plus, RotateCw, ShieldBan, ShieldCheck, TriangleAlert } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { qk } from "../../api/keys";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Skeleton, SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useCrowdSecStatus } from "../settings/crowdsec";
import { useHostNames } from "../uptime/api";
import { useScannerBlocks, useScannerSettings, useScannerStatus, useUnblockIP, type ScannerBlock, type ScannerStatus, type ScannerSuspect } from "./api";
import { BlockDialog } from "./BlockDialog";
import { CrowdSecTab } from "./CrowdSecTab";
import { IPCheck } from "./IPCheck";

type State = "active" | "released";
type Tab = State | "crowdsec";

function Tile({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col justify-between px-3 py-3.5 sm:px-5 sm:py-4">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="mt-1 text-xl font-semibold tracking-tight tabular-nums sm:text-2xl">{children}</dd>
    </div>
  );
}

function Tiles({ status }: { status: ScannerStatus | undefined }) {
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

/** Shown while the blocker does not block automatically (turned off, or stored settings unreadable). */
function OffBanner({ storedInvalid }: { storedInvalid: boolean }) {
  return (
    <div role="status" className="flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
      <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
      <div className="min-w-0">
        <p className="font-medium">Scanner blocker is off</p>
        <p className="mt-0.5 text-[13px] text-muted">
          {storedInvalid
            ? "The stored scanner settings could not be read, so no address is blocked automatically until valid settings are saved."
            : "No address is blocked automatically. Blocks you add by hand still work."}{" "}
          <Link to="/settings" className="font-medium text-accent hover:underline">
            Open Settings
          </Link>
        </p>
      </div>
    </div>
  );
}

/** Host names of an address's requests; IDs of deleted hosts show as "Deleted host". */
function Hosts({ ids, hostNames }: { ids: string[] | null; hostNames: Map<string, string> | null }) {
  if (!ids || ids.length === 0) return <span className="text-muted">–</span>;
  const names = ids.map((id) => hostNames?.get(id) ?? (hostNames ? "Deleted host" : id));
  const text = names.join(", ");
  return (
    <span className="block truncate" title={text}>
      {text}
    </span>
  );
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
  return b.expires_at ? <span title={formatDateTime(b.expires_at)}>{formatRelative(b.expires_at)}</span> : <span className="text-muted">until unblocked</span>;
}

/** Shown while CrowdSec is on: its blocks are separate from the scanner's list. */
function CrowdSecNote({ addresses }: { addresses: number }) {
  return (
    <p role="note" className="text-[13px] text-muted">
      CrowdSec blocks {formatNumber(addresses)} more {addresses === 1 ? "address" : "addresses"}, separately from the scanner blocks. See the CrowdSec tab.
    </p>
  );
}

function UnblockButton({ b, crowdsec }: { b: ScannerBlock; crowdsec: boolean }) {
  const unblock = useUnblockIP();
  return (
    <ConfirmDialog
      trigger={
        <Button variant="secondary" size="sm" aria-label={`Unblock ${b.ip}`}>
          Unblock
        </Button>
      }
      title={`Unblock ${b.ip}?`}
      description={
        crowdsec
          ? "The scanner blocker releases this address from its next request on, and its scanner score starts from zero. If CrowdSec also bans it, it stays blocked; check the CrowdSec tab."
          : "nginx answers this address again from its next request on, and its scanner score starts from zero."
      }
      confirmLabel="Unblock"
      onConfirm={() => unblock.mutateAsync(b.id).then(() => toast({ title: "Address unblocked", description: b.ip }))}
      pending={unblock.isPending}
      problem={unblock.error ? toProblem(unblock.error) : null}
    />
  );
}

function BlocksTable({
  blocks,
  state,
  canWrite,
  hostNames,
  crowdsec,
}: {
  blocks: ScannerBlock[];
  state: State;
  canWrite: boolean;
  hostNames: Map<string, string> | null;
  crowdsec: boolean;
}) {
  const actions = state === "active" && canWrite;
  return (
    <Table>
      <THead>
        <tr>
          <TH>IP address</TH>
          <TH className="hidden md:table-cell">Patterns</TH>
          <TH className="hidden lg:table-cell">Hosts</TH>
          <TH className="hidden text-right sm:table-cell">Hits</TH>
          <TH className="hidden sm:table-cell">Blocked</TH>
          <TH>{state === "active" ? "Expires" : "Released"}</TH>
          <TH className="hidden xl:table-cell">Note</TH>
          {actions && (
            <TH>
              <span className="sr-only">Actions</span>
            </TH>
          )}
        </tr>
      </THead>
      <TBody>
        {blocks.map((b) => (
          <TR key={b.id}>
            <TD className="max-w-48 sm:max-w-64">
              <span className="block truncate font-mono text-[13px]" title={b.ip}>
                {b.ip}
              </span>
              <Badge tone={b.reason === "auto" ? "warn" : "neutral"} className="mt-1">
                {b.reason === "auto" ? "auto" : "manual"}
              </Badge>
            </TD>
            <TD className="hidden max-w-56 font-mono text-[13px] md:table-cell">
              <Patterns patterns={b.patterns} />
            </TD>
            <TD className="hidden max-w-48 text-[13px] lg:table-cell">
              <Hosts ids={b.host_ids} hostNames={hostNames} />
            </TD>
            <TD className="hidden text-right text-[13px] tabular-nums sm:table-cell">{b.hits ? formatNumber(b.hits) : <span className="text-muted">–</span>}</TD>
            <TD className="hidden text-[13px] whitespace-nowrap sm:table-cell">
              {formatDateTime(b.created_at)}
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
              <TD className="text-right">
                <UnblockButton b={b} crowdsec={crowdsec} />
              </TD>
            )}
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

function BlockList({ state, canWrite, hostNames, crowdsec }: { state: State; canWrite: boolean; hostNames: Map<string, string> | null; crowdsec: boolean }) {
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
  if (list.length === 0) {
    return state === "active" ? (
      <EmptyState
        icon={<ShieldCheck />}
        title="No blocked addresses"
        description="An address is blocked when it asks for well-known weak paths like /.env or /wp-login.php often enough, or when you block it by hand."
      />
    ) : (
      <EmptyState icon={<ShieldBan />} title="No released blocks" description="Unblocked and expired blocks are kept here for 90 days." />
    );
  }
  return (
    <>
      <BlocksTable blocks={list} state={state} canWrite={canWrite} hostNames={hostNames} crowdsec={crowdsec} />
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

/** Addresses scored below the threshold: how close each is, and "Block now". */
function Watching({
  suspects,
  threshold,
  notFoundThreshold,
  canWrite,
  hostNames,
  onBlock,
}: {
  suspects: ScannerSuspect[];
  threshold: number | undefined;
  notFoundThreshold: number;
  canWrite: boolean;
  hostNames: Map<string, string> | null;
  onBlock: (ip: string) => void;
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
        <Table>
          <THead>
            <tr>
              <TH>IP address</TH>
              <TH>Hits</TH>
              <TH className="hidden md:table-cell">Patterns</TH>
              <TH className="hidden lg:table-cell">Hosts</TH>
              <TH className="hidden sm:table-cell">Last hit</TH>
              {canWrite && (
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              )}
            </tr>
          </THead>
          <TBody>
            {suspects.map((s) => (
              <TR key={s.ip}>
                <TD className="max-w-48 font-mono text-[13px] sm:max-w-64">
                  <span className="block truncate" title={s.ip}>
                    {s.ip}
                  </span>
                </TD>
                <TD className="text-[13px] whitespace-nowrap tabular-nums">
                  {formatNumber(s.hits)}
                  {threshold !== undefined && <span className="text-muted"> of {formatNumber(threshold)}</span>}
                  {notFoundThreshold > 0 && s.not_found > 0 && (
                    <span className="block text-xs text-muted">
                      {formatNumber(s.not_found)} of {formatNumber(notFoundThreshold)} not found
                    </span>
                  )}
                </TD>
                <TD className="hidden max-w-56 font-mono text-[13px] md:table-cell">
                  <Patterns patterns={s.patterns} />
                </TD>
                <TD className="hidden max-w-48 text-[13px] lg:table-cell">
                  <Hosts ids={s.host_ids} hostNames={hostNames} />
                </TD>
                <TD className="hidden text-[13px] whitespace-nowrap sm:table-cell" title={formatDateTime(s.last_hit)}>
                  {formatRelative(s.last_hit)}
                </TD>
                {canWrite && (
                  <TD className="text-right">
                    <Button variant="secondary" size="sm" aria-label={`Block ${s.ip} now`} onClick={() => onBlock(s.ip)}>
                      Block now
                    </Button>
                  </TD>
                )}
              </TR>
            ))}
          </TBody>
        </Table>
      )}
    </section>
  );
}

const tabs: { value: Tab; label: string }[] = [
  { value: "active", label: "Active" },
  { value: "released", label: "History" },
  { value: "crowdsec", label: "CrowdSec" },
];

/** /blocked-ips: blocks of the scanner blocker and by hand, the addresses close to a block, and manual blocks. */
export function BlockedIPsPage() {
  const can = useCan();
  const allowed = can("logs:read", "*");
  const canWrite = can("scanner:write", "*");
  const [sp, setSp] = useSearchParams();
  const tab: Tab = sp.get("state") === "released" ? "released" : sp.get("state") === "crowdsec" ? "crowdsec" : "active";
  const status = useScannerStatus(allowed);
  const settings = useScannerSettings(allowed);
  const crowdsec = useCrowdSecStatus(allowed);
  const crowdsecOn = crowdsec.data !== undefined && crowdsec.data.state !== "off";
  const hostNames = useHostNames();
  const [blocking, setBlocking] = useState<{ ip: string } | null>(null);
  const qc = useQueryClient();
  const fetching = useIsFetching({ queryKey: qk.scanner }) > 0;

  const header = (
    <PageHeader
      title="Blocked IPs"
      description="Addresses that probe for weak spots like /.env or /wp-login.php are blocked on all hosts except the admin host. nginx closes their connections without an answer."
      actions={
        allowed &&
        canWrite && (
          <Button onClick={() => setBlocking({ ip: "" })}>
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

  return (
    <>
      {header}
      <div className="space-y-6">
        {status.isError && !status.data ? (
          <ProblemAlert problem={toProblem(status.error)} />
        ) : (
          <>
            {status.data && !status.data.enabled && <OffBanner storedInvalid={settings.data?.stored_invalid ?? false} />}
            <Tiles status={status.data} />
          </>
        )}
        {crowdsecOn && <CrowdSecNote addresses={crowdsec.data?.addresses ?? 0} />}
        <IPCheck />
        <section aria-label="Blocks">
          <div className="mb-4 flex items-center gap-2">
            <Tabs value={tab} onValueChange={(v) => setSp(v === "active" ? {} : { state: v }, { replace: true })}>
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
                void qc.invalidateQueries({ queryKey: qk.scanner });
                void qc.invalidateQueries({ queryKey: ["crowdsec"] });
              }}
            >
              <RotateCw className={fetching ? "animate-spin" : undefined} aria-hidden />
            </Button>
          </div>
          {tab === "crowdsec" ? (
            <CrowdSecTab on={crowdsecOn} />
          ) : (
            <BlockList key={tab} state={tab} canWrite={canWrite} hostNames={hostNames} crowdsec={crowdsecOn} />
          )}
        </section>
        {status.data && (
          <Watching
            suspects={status.data.suspects ?? []}
            threshold={settings.data?.threshold}
            notFoundThreshold={settings.data?.not_found_threshold ?? 0}
            canWrite={canWrite}
            hostNames={hostNames}
            onBlock={(ip) => setBlocking({ ip })}
          />
        )}
      </div>
      <BlockDialog open={blocking !== null} onOpenChange={(o) => !o && setBlocking(null)} ip={blocking?.ip ?? ""} />
    </>
  );
}
