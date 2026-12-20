import { Plus, RotateCw } from "lucide-react";
import { useState } from "react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider } from "../fleet/instance";
import { useFleetInstances, useLiveFleet, useSelection, type Tagged } from "../fleet/lists";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { ShareCard } from "../fleet/ShareCard";
import { allowListKey, useRemoveAllowEntry, type AllowEntry } from "./api";
import { AllowDialog } from "./AllowDialog";

type Row = Tagged<AllowEntry>;

const pickEntries = (b: unknown) => (b as { entries?: AllowEntry[] | null }).entries ?? [];

function SourceBadge({ e }: { e: AllowEntry }) {
  if (e.source === "fleet") {
    return (
      <Badge tone="accent" title="The fleet allow list of this controller: it applies here and on the instances it is shared with.">
        Fleet list
      </Badge>
    );
  }
  if (e.source === "shared") {
    return (
      <Badge tone="accent" title="Shared by the fleet controller. Change it there.">
        Shared by {e.shared_by || "controller"}
      </Badge>
    );
  }
  return <Badge>Local</Badge>;
}

/** Remove of one entry on the row's instance (surrounding provider); shared entries are read-only. */
function RemoveEntry({ e }: { e: AllowEntry }) {
  const remove = useRemoveAllowEntry();
  if (e.source === "shared") return <span className="text-[13px] text-muted">Change it on {e.shared_by || "the controller"}</span>;
  const fleet = e.source === "fleet";
  return (
    <ConfirmDialog
      trigger={
        <Button variant="secondary" size="sm" aria-label={`Remove ${e.cidr} from the allow list`}>
          Remove
        </Button>
      }
      title={`Remove ${e.cidr} from the ${fleet ? "fleet " : ""}allow list?`}
      description={
        fleet
          ? "This controller and every instance the fleet list is shared with can block the address again from its next scored request (the instances at their next sync). Released blocks are not restored."
          : "The address can be blocked again from its next scored request. Released blocks are not restored."
      }
      confirmLabel="Remove"
      destructive
      onConfirm={() => remove.mutateAsync({ cidr: e.cidr, fleet }).then(() => toast({ title: "Removed from the allow list", description: e.cidr }))}
      pending={remove.isPending}
      problem={remove.error ? toProblem(remove.error) : null}
    />
  );
}

/**
 * Tab "Allow list" of Blocked IPs: the entries every selected instance never blocks (local list, the fleet list of a
 * controller, entries shared by the controller), Add (Runs on under All, the fleet list on a controller) and Remove on
 * the row's instance.
 */
export function AllowListTab() {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const showInstance = fleet.isController && sel.value === "all";
  const canWrite = useCan()("settings:write", "*");
  const { query, instances } = useLiveFleet<AllowEntry>("list-scanner-allow-list", {}, pickEntries, { key: allowListKey, refetchInterval: 30_000 });
  const readOnly = useReadOnlyInstances(instances);
  const [adding, setAdding] = useState(false);
  const rows: Row[] = query.data ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start gap-3">
        <p className="max-w-prose flex-1 text-sm text-muted">
          Addresses and ranges that are never blocked, neither by the scanner blocker nor by CrowdSec. Loopback, trusted proxies and (while “Never block
          private addresses” is on) private addresses are never blocked anyway and are not listed.
        </p>
        {canWrite && (
          <Button variant="secondary" onClick={() => setAdding(true)}>
            <Plus aria-hidden />
            Add
          </Button>
        )}
      </div>
      <InstanceBanners instances={instances} what="the allow list" />
      {query.isPending ? (
        <SkeletonRows rows={3} />
      ) : query.isError && !query.data ? (
        <div className="space-y-3">
          <ProblemAlert problem={toProblem(query.error)} />
          <Button variant="secondary" size="sm" onClick={() => query.refetch()} pending={query.isFetching}>
            <RotateCw aria-hidden />
            Try again
          </Button>
        </div>
      ) : rows.length === 0 ? (
        <p className="rounded-xl border border-dashed border-line px-4 py-6 text-center text-sm text-muted">The allow list is empty.</p>
      ) : (
        <Table>
          <THead>
            <tr>
              <TH>Address or range</TH>
              {showInstance && <TH>Instance</TH>}
              <TH>List</TH>
              {canWrite && (
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              )}
            </tr>
          </THead>
          <TBody>
            {rows.map((e) => (
              <TR key={`${e._instance ?? "local"}:${e.source}:${e.cidr}`}>
                <TD className="max-w-64 font-mono text-[13px]">
                  <span className="block truncate" title={e.cidr}>
                    {e.cidr}
                  </span>
                </TD>
                {showInstance && (
                  <TD className="max-w-32">
                    <span className="block truncate text-[13px]">{e._instanceName}</span>
                  </TD>
                )}
                <TD>
                  <SourceBadge e={e} />
                </TD>
                {canWrite && (
                  <TD className="text-right">
                    {!readOnly.has(e._instance ?? "local") && (
                      <InstanceProvider value={e._instance}>
                        <RemoveEntry e={e} />
                      </InstanceProvider>
                    )}
                  </TD>
                )}
              </TR>
            ))}
          </TBody>
        </Table>
      )}
      <p className="text-[13px] text-muted">Each instance holds up to 100 local entries, 100 shared.</p>
      <ShareCard kind="allow_list" id="allow_list" />
      <AllowDialog open={adding} onOpenChange={setAdding} />
    </div>
  );
}
