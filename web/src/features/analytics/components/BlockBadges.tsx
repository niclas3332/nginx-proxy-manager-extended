import { MoreHorizontal } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { ConfirmDialog } from "../../../components/ConfirmDialog";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "../../../components/ui/dropdown-menu";
import { toast } from "../../../components/ui/toast";
import { Tooltip } from "../../../components/ui/tooltip";
import { formatDateTime } from "../../../lib/format";
import { toProblem } from "../../../lib/problem";
import { useCan } from "../../auth/useMe";
import { InstanceProvider, listPath, useInstance, type InstanceRef } from "../../fleet/instance";
import { useFleetInstances, useSelection } from "../../fleet/lists";
import { AllowAddressDialog } from "../../scanner/AllowDialog";
import { useUnblockIP } from "../../scanner/api";
import { BlockDialog } from "../../scanner/BlockDialog";
import { profileHref } from "../../threats/api";
import { blockReasonLabel, refusedHelp, refusedLabel, sourceNames } from "../../threats/labels";
import { invalidateBlockState } from "../../scanner/invalidateBlockState";
import type { BlockSource, IPBlock, UAMatch } from "../blockState";
import { validAddress } from "../conds";
import { limitBadge } from "../../rules/model";

/** "Refused: <reason>" of a request a blocking check refused (row field blocked); nothing for an empty value. */
export function RefusedBadge({ blocked }: { blocked: string }) {
  if (!blocked) return null;
  return (
    <Badge tone="danger" className="px-1.5" title={refusedHelp[blocked] ?? `Refused by ${refusedLabel(blocked)}`}>
      {limitBadge(blocked) ?? `Refused: ${refusedLabel(blocked)}`}
    </Badge>
  );
}

function sourceLine(s: BlockSource, ended: boolean): string {
  const parts = [sourceNames[s.kind] ?? s.kind];
  const reason = blockReasonLabel(s.reason);
  if (reason) parts.push(reason);
  if (ended) parts.push(s.ended_at ? `ended ${formatDateTime(s.ended_at)}` : "ended");
  else parts.push(s.until ? `until ${formatDateTime(s.until)}` : "until unblocked");
  return parts.join(" · ");
}

/**
 * "Blocked" (sources and until in the tooltip) or "Was blocked" (ended in the last 30 days) of an address; nothing
 * otherwise. link: the badge opens the address profile (off inside a row that is a button itself); instance: the
 * instance the row comes from (undefined = the page's selection).
 */
export function AddressBadge({ ip, info, link = true, instance }: { ip: string; info?: IPBlock; link?: boolean; instance?: InstanceRef }) {
  if (!info || (info.state !== "blocked" && info.state !== "was_blocked")) return null;
  const blocked = info.state === "blocked";
  const sources = (info.sources ?? []).filter((s) => (blocked ? !s.ended_at : true));
  const tip = (
    <span className="block space-y-0.5">
      {sources.length === 0 ? (blocked ? "Blocked" : "Was blocked in the last 30 days") : sources.map((s, i) => <span key={i} className="block">{sourceLine(s, !blocked)}</span>)}
    </span>
  );
  const badge = (
    <Badge tone={blocked ? "danger" : "warn"} className="px-1.5 font-sans">
      {blocked ? "Blocked" : "Was blocked"}
    </Badge>
  );
  return (
    <Tooltip content={tip}>
      {link ? (
        <Link to={profileHref(ip, instance)} className="inline-flex shrink-0 rounded-full" aria-label={`${blocked ? "Blocked" : "Was blocked"}: show the profile of ${ip}`}>
          {badge}
        </Link>
      ) : (
        <span className="inline-flex shrink-0">{badge}</span>
      )}
    </Tooltip>
  );
}

/**
 * "Blocked UA" with the matching entry of the blocked user-agent list; link to Rules → Blocked user agents of the
 * row's instance (instance; undefined = the page's selection).
 */
export function UABadge({ match, link = true, instance }: { match?: UAMatch; link?: boolean; instance?: InstanceRef }) {
  const fleet = useFleetInstances();
  const sel = useSelection();
  if (!match) return null;
  const on = instance === undefined ? (sel.value === "all" ? undefined : sel.value) : (instance ?? (fleet.isController ? "local" : null));
  const tip = `Matches the blocked user agent “${match.pattern}”${match.builtin ? " (built in)" : ""}${match.ban ? "; bans the address at once" : ""}.`;
  const badge = (
    <Badge tone="danger" className="px-1.5 font-sans">
      Blocked UA
    </Badge>
  );
  return (
    <Tooltip content={tip}>
      {link ? (
        <Link to={listPath(on, "/rules#user_agents")} className="inline-flex shrink-0 rounded-full" aria-label={`Blocked UA: ${match.pattern}, show the blocked user agents`}>
          {badge}
        </Link>
      ) : (
        <span className="inline-flex shrink-0">{badge}</span>
      )}
    </Tooltip>
  );
}

function Menu({ ip, info }: { ip: string; info?: IPBlock }) {
  const can = useCan();
  const inst = useInstance();
  const [dialog, setDialog] = useState<"block" | "unblock" | "allow" | null>(null);
  const unblock = useUnblockIP();
  const canBlock = can("scanner:write", "*");
  const canAllow = can("settings:write", "*");
  // Active scanner blocks (also fleet copies) of the address; CrowdSec decisions are removed on the CrowdSec tab.
  const active = info?.state === "blocked" ? (info.sources ?? []).filter((s) => (s.kind === "scanner" || s.kind === "fleet") && !s.ended_at && s.id !== "" && s.id !== 0) : [];
  if (!canBlock && !canAllow) return null;
  const close = (o: boolean) => {
    if (!o) {
      setDialog(null);
      void invalidateBlockState([inst]);
    }
  };
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="ghost" size="icon" className="size-7" aria-label={`Actions for ${ip}`}>
            <MoreHorizontal aria-hidden />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          {canBlock && <DropdownMenuItem onSelect={() => setDialog("block")}>{active.length > 0 ? "Block again…" : "Block…"}</DropdownMenuItem>}
          {canBlock && active.length > 0 && <DropdownMenuItem onSelect={() => setDialog("unblock")}>Unblock…</DropdownMenuItem>}
          {canAllow && <DropdownMenuItem onSelect={() => setDialog("allow")}>Allow…</DropdownMenuItem>}
        </DropdownMenuContent>
      </DropdownMenu>
      <BlockDialog open={dialog === "block"} onOpenChange={close} ip={ip} fixed />
      <AllowAddressDialog cidr={ip} open={dialog === "allow"} onOpenChange={close} />
      <ConfirmDialog
        open={dialog === "unblock"}
        onOpenChange={close}
        title={`Unblock ${ip}?`}
        description="The scanner blocker releases this address from its next request on, and its scanner score starts from zero. A range block that covers it is released as a whole. With the CrowdSec machine login, npme also removes the CrowdSec decisions of exactly this address."
        confirmLabel="Unblock"
        onConfirm={async () => {
          for (const s of active) await unblock.mutateAsync({ id: String(s.id), fleet: s.kind === "fleet" });
          toast({ title: "Address unblocked", description: ip });
          await invalidateBlockState([inst, null]);
        }}
        pending={unblock.isPending}
        problem={unblock.error ? toProblem(unblock.error) : null}
      />
    </>
  );
}

/**
 * Row menu of an address (Block, Unblock, Allow): shown only with the rights, and it works on the row's instance
 * (instance; undefined = the surrounding one). After a change the block lookup reloads.
 */
export function RowBlockMenu({ ip, instance, info }: { ip: string; instance?: InstanceRef; info?: IPBlock }) {
  if (!validAddress(ip)) return null;
  if (instance === undefined) return <Menu ip={ip} info={info} />;
  return (
    <InstanceProvider value={instance}>
      <Menu ip={ip} info={info} />
    </InstanceProvider>
  );
}
