import { BellRing, MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "../../components/ui/dropdown-menu";
import { Switch } from "../../components/ui/switch";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { Tooltip } from "../../components/ui/tooltip";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, useInstance, type InstanceRef } from "../fleet/instance";
import { InstanceGroupSelect, InstanceRows, useGroupedByInstance, useReadOnlyInstances } from "../fleet/listUtil";
import { rowKey, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { SharedBadge } from "../fleet/ShareCard";
import { hostsQuery, type Host } from "../hosts/api";
import {
  channelsQuery,
  pickChannels,
  pickRules,
  rulesQuery,
  useDeleteRule,
  useEventTypes,
  useToggleRule,
  type NotifyRule,
} from "./api";
import { repeatLabel, RuleDialog } from "./RuleDialog";

type Row = Tagged<NotifyRule>;

const scoped = (instance: InstanceRef, id: string) => `${instance ?? "local"}:${id}`;

/**
 * One rule row. It sits inside the row's InstanceProvider, so the rights, the switch and the menu work on the row's
 * instance. A copy shared by the controller and a row of an instance that cannot take a change now (readOnly) have no
 * controls.
 */
function RuleRow({
  r,
  eventName,
  hostName,
  channelName,
  showInstance,
  readOnly,
  onEdit,
  onDelete,
}: {
  r: Row;
  eventName: (id: string) => string;
  hostName: (id: string) => string;
  channelName: (id: string) => string;
  showInstance: boolean;
  readOnly: boolean;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const can = useCan();
  const inst = useInstance();
  const toggle = useToggleRule();
  const write = !readOnly && can("notifications:write");
  const remove = !readOnly && can("notifications:delete");
  return (
    <TR>
      <TD className="max-w-40 font-medium">
        <span className="block truncate">{r.name}</span>
        {r.fleet_managed && <SharedBadge className="mt-1" />}
      </TD>
      {showInstance && (
        <TD className="max-w-28 sm:max-w-40">
          <span className="block truncate text-[13px] font-normal">{r._instanceName}</span>
        </TD>
      )}
      <TD className="max-w-64">
        <span className="flex flex-wrap gap-1">
          {(r.event_types ?? []).map((id) => (
            <Badge key={id}>{eventName(id)}</Badge>
          ))}
        </span>
      </TD>
      <TD className="hidden max-w-48 md:table-cell">
        {(r.host_ids ?? []).length === 0 ? (
          <span className="text-xs text-muted">All hosts</span>
        ) : (
          <span className="text-[13px]">{(r.host_ids ?? []).map(hostName).join(", ")}</span>
        )}
      </TD>
      <TD className="hidden max-w-48 sm:table-cell">
        <span className="text-[13px]">{(r.channel_ids ?? []).map(channelName).join(", ")}</span>
      </TD>
      <TD className="hidden whitespace-nowrap lg:table-cell">{repeatLabel(r.repeat_minutes)}</TD>
      <TD className="hidden whitespace-nowrap lg:table-cell">
        {r.quiet_start && r.quiet_end ? `${r.quiet_start}–${r.quiet_end}` : <span className="text-xs text-muted">–</span>}
      </TD>
      <TD>
        <Switch
          checked={r.enabled}
          disabled={!write || r.fleet_managed || toggle.isPending}
          aria-label={`${r.name} enabled`}
          onCheckedChange={(enabled) =>
            toggle.mutate(
              { rule: r, enabled, instance: inst },
              {
                onError: (e) =>
                  toast({
                    title: "Not saved",
                    description: toProblem(e).detail,
                    tone: "danger",
                  }),
              },
            )
          }
        />
      </TD>
      <TD className="w-10 pr-2 text-right">
        {r.fleet_managed ? (
          <Tooltip content="Shared by the fleet controller. Change it there.">
            <span tabIndex={0} className="rounded-sm text-xs text-muted">
              Read only
            </span>
          </Tooltip>
        ) : (
          (write || remove) && (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="ghost" size="icon" className="size-8" aria-label={`Actions for ${r.name}`}>
                  <MoreHorizontal aria-hidden />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {write && (
                  <DropdownMenuItem onSelect={onEdit}>
                    <Pencil aria-hidden />
                    Edit
                  </DropdownMenuItem>
                )}
                {remove && (
                  <>
                    {write && <DropdownMenuSeparator />}
                    <DropdownMenuItem destructive onSelect={onDelete}>
                      <Trash2 aria-hidden />
                      Delete
                    </DropdownMenuItem>
                  </>
                )}
              </DropdownMenuContent>
            </DropdownMenu>
          )
        )}
      </TD>
    </TR>
  );
}

/**
 * The rules of the selected instance; with All on a controller those of every instance in one list (instance column,
 * copies shared by the controller marked). Add asks "Runs on" under All; edit and delete work on the row's instance.
 */
export function RulesTab() {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const { query: rules, instances } = useMergedList({
    op: "list-notification-rules",
    local: rulesQuery,
    pick: pickRules,
  });
  const { query: channels } = useMergedList({
    op: "list-notification-channels",
    local: channelsQuery,
    pick: pickChannels,
  });
  // Without permission to read hosts the IDs are shown.
  const readHosts = can("hosts:read");
  const { query: hosts, instances: hostInstances } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
    enabled: readHosts,
  });
  const events = useEventTypes();
  const readOnlyInstances = useReadOnlyInstances(instances);
  const grouped = useGroupedByInstance();
  const showInstance = fleet.isController && selection.value === "all";
  const [editing, setEditing] = useState<Row | "new" | null>(null);
  const [deleting, setDeleting] = useState<Row | null>(null);
  const del = useDeleteRule(deleting ? deleting._instance : null);
  const write = can("notifications:write");
  const channelNames = useMemo(() => new Map((channels.data ?? []).map((c) => [scoped(c._instance, c.id), c.name])), [channels.data]);
  const hostNames = useMemo(
    () => (hosts.data ? new Map(hosts.data.map((h) => [scoped(h._instance, h.id), h.name])) : null),
    [hosts.data],
  );
  // Instances whose host list is known (not a controller: this instance once loaded); the others show IDs.
  const hostsKnown = useMemo(
    () => (hostInstances ? new Set(hostInstances.filter((i) => !i.error).map((i) => i.id)) : new Set(hosts.data ? ["local"] : [])),
    [hostInstances, hosts.data],
  );
  const eventName = (id: string) =>
    id === "*"
      ? "All events"
      : (events.data?.find((e) => e.id === id)?.name ?? id);
  // A stored ID whose host is gone is a deleted host.
  const hostNameOf = (instance: InstanceRef) => (id: string) =>
    hostNames && hostsKnown.has(instance ?? "local") ? (hostNames.get(scoped(instance, id)) ?? "deleted host") : id;
  const channelNameOf = (instance: InstanceRef) => (id: string) => channelNames.get(scoped(instance, id)) ?? id;
  const edited =
    editing === "new" || editing === null
      ? undefined
      : (rules.data?.find((r) => rowKey(r) === rowKey(editing)) ?? editing);
  const columns = 8 + (showInstance ? 1 : 0);

  const addButton = write && (
    <Button onClick={() => setEditing("new")}>
      <Plus aria-hidden />
      Add rule
    </Button>
  );

  return (
    <>
      <InstanceBanners instances={instances} what="notification rules" />
      {((rules.data && rules.data.length > 0 && write) || fleet.isController) && (
        <div className="mb-4 flex flex-wrap justify-end gap-2">
          <InstanceGroupSelect />
          {rules.data && rules.data.length > 0 && addButton}
        </div>
      )}
      <QueryState
        query={rules}
        empty={
          <EmptyState
            icon={<BellRing />}
            title="No rules yet"
            description="A rule picks events (for example a certificate that is about to expire) and sends them to your channels. Without a rule nothing is sent."
            action={addButton}
          />
        }
      >
        {(list) => (
          <Table>
            <THead>
              <tr>
                <TH>Name</TH>
                {showInstance && <TH>Instance</TH>}
                <TH>Events</TH>
                <TH className="hidden md:table-cell">Hosts</TH>
                <TH className="hidden sm:table-cell">Channels</TH>
                <TH className="hidden lg:table-cell">Repeat</TH>
                <TH className="hidden lg:table-cell">Quiet hours</TH>
                <TH>Enabled</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              <InstanceRows
                items={[...list].sort((a, b) => a.name.localeCompare(b.name) || a._instanceName.localeCompare(b._instanceName))}
                grouped={grouped}
                colSpan={columns}
                row={(r) => (
                  <InstanceProvider key={rowKey(r)} value={r._instance}>
                    <RuleRow
                      r={r}
                      eventName={eventName}
                      hostName={hostNameOf(r._instance)}
                      channelName={channelNameOf(r._instance)}
                      showInstance={showInstance}
                      readOnly={readOnlyInstances.has(r._instance ?? "local")}
                      onEdit={() => setEditing(r)}
                      onDelete={() => setDeleting(r)}
                    />
                  </InstanceProvider>
                )}
              />
            </TBody>
          </Table>
        )}
      </QueryState>

      <InstanceProvider value={editing === null || editing === "new" ? null : editing._instance}>
        <RuleDialog open={editing !== null} onOpenChange={(o) => !o && setEditing(null)} rule={edited} />
      </InstanceProvider>
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete rule "${deleting?.name ?? ""}"${showInstance && deleting ? ` on ${deleting._instanceName}` : ""}?`}
        description="Events that only this rule sent are no longer sent anywhere."
        confirmLabel="Delete rule"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync(deleting.id);
          toast({ title: "Rule deleted", description: deleting.name });
        }}
      />
    </>
  );
}
