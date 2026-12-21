import { BellRing, MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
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
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Switch } from "../../components/ui/switch";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { Tooltip } from "../../components/ui/tooltip";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, useInstance, type InstanceRef } from "../fleet/instance";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { InstancesCell, useFleetGrouping, type FleetEntry } from "../fleet/FleetGrouping";
import { instanceNames } from "../fleet/fleetGroup";
import { useInstanceSkip } from "../fleet/InstanceChooser";
import { copiesOf, CopiesMenu, CopiesProvider, editTargets, type Copy } from "../fleet/copies";
import { mergeChanged, same } from "../fleet/formModel";
import { rowKey, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { SharedBadge } from "../fleet/ShareCard";
import { hostsQuery, type Host } from "../hosts/api";
import {
  channelsQuery,
  pickChannels,
  pickRules,
  ruleToInput,
  rulesQuery,
  useDeleteRule,
  useEventTypes,
  useToggleRule,
  type NotifyRule,
  type NotifyRuleInput,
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
  instanceCell,
  readOnly,
  onEdit,
  onDelete,
  actions,
}: {
  r: Row;
  eventName: (id: string) => string;
  hostName: (id: string) => string;
  channelName: (id: string) => string;
  /** The Instance cell (under All); absent = no Instance column. */
  instanceCell?: ReactNode;
  readOnly: boolean;
  onEdit: () => void;
  onDelete: () => void;
  /** Actions of an entry on several independent instances (instead of the menu of r); the switch is then read-only. */
  actions?: ReactNode;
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
      {instanceCell !== undefined && <TD className="max-w-28 font-normal sm:max-w-44">{instanceCell}</TD>}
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
          disabled={!write || r.fleet_managed || toggle.isPending || actions !== undefined}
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
        {actions !== undefined ? (
          actions
        ) : r.fleet_managed ? (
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

/** The row a grouped entry shows and acts on: the one rule that is not a shared copy, else the first (see ChannelsTab). */
function primaryOf(e: FleetEntry<NotifyRule>): { row: Row; alone: boolean } {
  const own = e.rows.filter((r) => !r.fleet_managed);
  if (own.length === 1) return { row: own[0], alone: true };
  return { row: e.row, alone: e.rows.length === 1 };
}

/**
 * The rules of the selected instance; with All on a controller those of every instance in one list: a rule that is
 * the same on several instances (same name, events, host and channel names, repeat, quiet hours and state) is one
 * row with "All instances" or "2 of 4". Search, filters, sorting and grouping run in the browser. Add asks "Runs on"
 * under All; Edit of a row changes the original (shared copies follow) or every independent copy together; "Edit only
 * on <instance>…" and "Delete on <instance>…" sit in the row's menu.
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
  const deleteSkip = useInstanceSkip("notifications:delete", readOnlyInstances);
  const showInstance = fleet.isController && selection.value === "all";
  const [editing, setEditing] = useState<Row | "new" | null>(null);
  // The other identical copies an edit also saves (one "Edit" of a grouped row).
  const [copies, setCopies] = useState<Copy[]>([]);
  const edit = (rows: Row[]) => {
    setEditing(rows[0]);
    setCopies(copiesOf(rows.slice(1)));
  };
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
  // IDs differ per instance: two rules are the same when their names and settings are.
  const sameRule = (r: Row) =>
    JSON.stringify([
      r.name,
      [...(r.event_types ?? [])].sort(),
      (r.host_ids ?? []).map(hostNameOf(r._instance)).sort(),
      (r.channel_ids ?? []).map(channelNameOf(r._instance)).sort(),
      r.repeat_minutes,
      r.quiet_start,
      r.quiet_end,
      r.enabled,
    ]);
  const grouping = useFleetGrouping(rules.data, sameRule, instances);
  const table = useDataTable(grouping.entries, {
    search: (e) => [
      e.row.name,
      ...(e.row.event_types ?? []).map(eventName),
      ...(e.row.channel_ids ?? []).map(channelNameOf(e.row._instance)),
      ...(e.row.host_ids ?? []).map(hostNameOf(e.row._instance)),
      ...instanceNames(e),
    ],
    filters: [
      { key: "event", label: "Event", value: (e) => e.row.event_types ?? [], labelOf: eventName },
      { key: "channel", label: "Channel", value: (e) => (e.row.channel_ids ?? []).map(channelNameOf(e.row._instance)) },
      { key: "enabled", label: "State", value: (e) => (e.row.enabled ? "on" : "off"), labelOf: (v) => (v === "on" ? "Enabled" : "Disabled") },
      ...(showInstance ? [grouping.instanceFilter] : []),
    ],
    sorts: {
      name: (e) => e.row.name,
      enabled: (e) => e.row.enabled,
      repeat: (e) => e.row.repeat_minutes,
      ...(showInstance ? { instance: (e: FleetEntry<NotifyRule>) => (e.all ? "" : e.instances.map((i) => i.name).join(", ")) } : {}),
    },
    groups: showInstance ? [grouping.instanceGroup] : [],
    initial: { sort: { key: "name", dir: "asc" } },
  });
  const edited =
    editing === "new" || editing === null
      ? undefined
      : (rules.data?.find((r) => rowKey(r) === rowKey(editing)) ?? editing);
  const columns = 8 + (showInstance ? 1 : 0);

  // Host and channel IDs differ per instance: a copy gets the IDs of the same names on its instance.
  const copyBody = (body: NotifyRuleInput, c: Copy): NotifyRuleInput => {
    if (editing === null || editing === "new") return body;
    const from = editing;
    const orig = ruleToInput(from);
    const out = mergeChanged(orig, body, ruleToInput(c.row as Row));
    const move = (ids: string[], list: { _instance: InstanceRef; id: string; name: string }[], nameOf: (id: string) => string, what: string) =>
      ids.map((id) => {
        const name = nameOf(id);
        const hit = list.find((x) => x._instance === c.ref && x.name === name);
        if (!hit) throw new Error(`it has no ${what} named "${name}"`);
        return hit.id;
      });
    if (!same(body.host_ids, orig.host_ids)) out.host_ids = move(body.host_ids ?? [], hosts.data ?? [], hostNameOf(from._instance), "host");
    if (!same(body.channel_ids, orig.channel_ids)) out.channel_ids = move(body.channel_ids ?? [], channels.data ?? [], channelNameOf(from._instance), "channel");
    return out;
  };

  const addButton = write && (
    <Button
      onClick={() => {
        setCopies([]);
        setEditing("new");
      }}
    >
      <Plus aria-hidden />
      Add rule
    </Button>
  );

  return (
    <>
      <InstanceBanners instances={instances} what="notification rules" />
      {rules.data && rules.data.length > 0 && write && <div className="mb-4 flex flex-wrap justify-end gap-2">{addButton}</div>}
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
        {() => (
          <>
            <DataTableToolbar table={table} label="Search rules" />
            {table.empty ? (
              <NoMatch table={table} what="rules" />
            ) : (
              <Table>
                <THead>
                  <tr>
                    <SortTH table={table} sortKey="name">
                      Name
                    </SortTH>
                    {showInstance && (
                      <SortTH table={table} sortKey="instance">
                        Instance
                      </SortTH>
                    )}
                    <TH>Events</TH>
                    <TH className="hidden md:table-cell">Hosts</TH>
                    <TH className="hidden sm:table-cell">Channels</TH>
                    <SortTH table={table} sortKey="repeat" className="hidden lg:table-cell">
                      Repeat
                    </SortTH>
                    <TH className="hidden lg:table-cell">Quiet hours</TH>
                    <SortTH table={table} sortKey="enabled">
                      Enabled
                    </SortTH>
                    <TH>
                      <span className="sr-only">Actions</span>
                    </TH>
                  </tr>
                </THead>
                <TBody>
                  <DataTableRows
                    table={table}
                    colSpan={columns}
                    row={(e) => {
                      const { row: r, alone } = primaryOf(e);
                      // Several independent copies: one Edit changes all of them; per copy in the menu.
                      const targets = write ? editTargets(e.rows, readOnlyInstances) : [];
                      return (
                        <InstanceProvider key={e.key} value={r._instance}>
                          <RuleRow
                            r={r}
                            eventName={eventName}
                            hostName={hostNameOf(r._instance)}
                            channelName={channelNameOf(r._instance)}
                            instanceCell={showInstance ? <InstancesCell entry={e} total={grouping.total} /> : undefined}
                            readOnly={readOnlyInstances.has(r._instance ?? "local")}
                            onEdit={() => edit([r])}
                            onDelete={() => setDeleting(r)}
                            actions={
                              alone ? undefined : (
                                <CopiesMenu
                                  label={r.name}
                                  rows={editTargets(e.rows, readOnlyInstances)}
                                  onEdit={targets.length > 0 ? () => edit(targets) : undefined}
                                  onEditOne={write ? (x) => edit([x]) : undefined}
                                  perCopy={(x) =>
                                    !deleteSkip(x._instance) && (
                                      <DropdownMenuItem destructive onSelect={() => setDeleting(x)}>
                                        <Trash2 aria-hidden />
                                        Delete on {x._instanceName}…
                                      </DropdownMenuItem>
                                    )
                                  }
                                />
                              )
                            }
                          />
                        </InstanceProvider>
                      );
                    }}
                  />
                </TBody>
              </Table>
            )}
          </>
        )}
      </QueryState>

      <InstanceProvider value={editing === null || editing === "new" ? null : editing._instance}>
        <CopiesProvider value={editing === "new" ? [] : copies}>
          <RuleDialog open={editing !== null} onOpenChange={(o) => !o && setEditing(null)} rule={edited} copyBody={copyBody} />
        </CopiesProvider>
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
