import { Bell, MoreHorizontal, Pencil, Plus, Send, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";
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
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, useInstance } from "../fleet/instance";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { rowKey, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { SharedBadge } from "../fleet/ShareCard";
import { InstancesCell, useFleetGrouping, type FleetEntry } from "../fleet/FleetGrouping";
import { instanceNames } from "../fleet/fleetGroup";
import { InstanceChooserButton, useInstanceSkip } from "../fleet/InstanceChooser";
import { copiesOf, CopiesMenu, CopiesProvider, editTargets, type Copy } from "../fleet/copies";
import {
  channelsQuery,
  invalidateChannels,
  pickChannels,
  useChannelTypes,
  useDeleteChannel,
  useTestChannel,
  useToggleChannel,
  type NotifyChannel,
} from "./api";
import { ChannelDialog } from "./ChannelDialog";
import { WebPushDevices } from "./WebPushDevices";

type Row = Tagged<NotifyChannel>;

function Status({ c }: { c: NotifyChannel }) {
  return (
    <div className="space-y-0.5 text-xs">
      {c.last_success_at ? (
        <p className="text-muted">
          Last success: {formatDateTime(c.last_success_at)}
        </p>
      ) : (
        <p className="text-muted">Nothing sent yet</p>
      )}
      {c.last_error && (
        <p className="break-words text-danger">
          Last error
          {c.last_error_at ? ` (${formatDateTime(c.last_error_at)})` : ""}:{" "}
          {c.last_error}
        </p>
      )}
    </div>
  );
}

/**
 * One channel row. It sits inside the row's InstanceProvider, so the rights, the switch, the test and the menu work
 * on the row's instance. A copy shared by the controller and a row of an instance that cannot take a change now
 * (readOnly) have no controls.
 */
function ChannelRow({
  c,
  typeName,
  instanceCell,
  readOnly,
  onEdit,
  onDelete,
  actions,
}: {
  c: Row;
  typeName: (id: string) => string;
  /** The Instance cell (under All); absent = no Instance column. */
  instanceCell?: ReactNode;
  readOnly: boolean;
  onEdit: () => void;
  onDelete: () => void;
  /** Actions of an entry on several independent instances (instead of the menu of c); the switch is then read-only. */
  actions?: ReactNode;
}) {
  const can = useCan();
  const inst = useInstance();
  const toggle = useToggleChannel();
  const test = useTestChannel(inst);
  const write = !readOnly && can("notifications:write");
  const remove = !readOnly && can("notifications:delete");
  const subs = c.subscriptions ?? [];

  const sendTest = () =>
    test.mutate(c.id, {
      onSuccess: (r) =>
        toast(
          r.ok
            ? { title: "Sent", description: c.name }
            : { title: "Test failed", description: r.detail, tone: "danger" },
        ),
      onError: (e) =>
        toast({
          title: "Test failed",
          description: toProblem(e).detail,
          tone: "danger",
        }),
    });

  return (
    <TR>
      <TD className="max-w-48 sm:max-w-60">
        <span className="block truncate font-medium">{c.name}</span>
        {c.fleet_managed && <SharedBadge className="mt-1" />}
        <span className="mt-0.5 block truncate text-xs text-muted sm:hidden">
          {typeName(c.type)}
        </span>
        {c.type === "webpush" && (
          <>
            <Badge className="mt-1">
              {subs.length === 1 ? "1 browser" : `${subs.length} browsers`}
            </Badge>
            {/* Browsers subscribe on the admin domain of their own instance; another instance's browsers can be removed here.
                The browsers of a shared channel are managed on the controller (409 fleet_managed here). */}
            <WebPushDevices channel={c} write={write && !c.fleet_managed} />
          </>
        )}
      </TD>
      {instanceCell !== undefined && <TD className="max-w-28 sm:max-w-44">{instanceCell}</TD>}
      <TD className="hidden sm:table-cell">{typeName(c.type)}</TD>
      <TD>
        <Switch
          checked={c.enabled}
          disabled={!write || c.fleet_managed || toggle.isPending || actions !== undefined}
          aria-label={`${c.name} enabled`}
          onCheckedChange={(enabled) =>
            toggle.mutate(
              { channel: c, enabled, instance: inst },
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
      <TD className="hidden max-w-80 md:table-cell">
        <Status c={c} />
      </TD>
      <TD className="w-10 pr-2 text-right">
        {actions !== undefined ? (
          actions
        ) : c.fleet_managed ? (
          <Tooltip content="Shared by the fleet controller. Change it there.">
            <span tabIndex={0} className="rounded-sm text-xs text-muted">
              Read only
            </span>
          </Tooltip>
        ) : (
          (write || remove) && (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="ghost"
                  size="icon"
                  className="size-8"
                  aria-label={`Actions for ${c.name}`}
                >
                  <MoreHorizontal aria-hidden />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {write && (
                  <>
                    <DropdownMenuItem disabled={test.isPending} onSelect={sendTest}>
                      <Send aria-hidden />
                      {test.isPending ? "Sending…" : "Send test"}
                    </DropdownMenuItem>
                    <DropdownMenuItem onSelect={onEdit}>
                      <Pencil aria-hidden />
                      Edit
                    </DropdownMenuItem>
                  </>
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
 * The row a grouped entry shows and acts on: the one channel that is not a copy shared by the controller (editing it
 * changes the copies too), else the first; alone = its actions cover the whole entry.
 */
function primaryOf(e: FleetEntry<NotifyChannel>): { row: Row; alone: boolean } {
  const own = e.rows.filter((r) => !r.fleet_managed);
  if (own.length === 1) return { row: own[0], alone: true };
  return { row: e.row, alone: e.rows.length === 1 };
}

/** Channels are the same on several instances when name, type, configuration and state match (secrets are never sent). */
const sameChannel = (c: Row) => JSON.stringify([c.name, c.type, c.enabled, c.config ?? null]);

/**
 * The channels of the selected instance; with All on a controller those of every instance in one list: a channel
 * that is the same on several instances (for example the controller's channel and its shared copies) is one row with
 * "All instances" or "2 of 4". Search, filters, sorting and grouping run in the browser. Add asks "Runs on" under All;
 * Edit of a row changes the original (shared copies follow) or every independent copy together; "Edit only on
 * <instance>…" and "Delete on <instance>…" sit in the row's menu, Test asks which copies.
 */
export function ChannelsTab() {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const { query: channels, instances } = useMergedList({
    op: "list-notification-channels",
    local: channelsQuery,
    pick: pickChannels,
  });
  const readOnlyInstances = useReadOnlyInstances(instances);
  const showInstance = fleet.isController && selection.value === "all";
  const types = useChannelTypes();
  const [editing, setEditing] = useState<Row | "new" | null>(null);
  // The other identical copies an edit also saves (one "Edit" of a grouped row).
  const [copies, setCopies] = useState<Copy[]>([]);
  const edit = (rows: Row[]) => {
    setEditing(rows[0]);
    setCopies(copiesOf(rows.slice(1)));
  };
  const [deleting, setDeleting] = useState<Row | null>(null);
  const del = useDeleteChannel(deleting ? deleting._instance : null);
  const write = can("notifications:write");
  const writeSkip = useInstanceSkip("notifications:write", readOnlyInstances);
  const deleteSkip = useInstanceSkip("notifications:delete", readOnlyInstances);
  const typeName = (id: string) =>
    types.data?.find((t) => t.id === id)?.name ?? id;
  const grouping = useFleetGrouping(channels.data, sameChannel, instances);
  const table = useDataTable(grouping.entries, {
    search: (e) => [e.row.name, typeName(e.row.type), ...instanceNames(e)],
    filters: [
      { key: "type", label: "Type", value: (e) => e.row.type, labelOf: typeName },
      { key: "enabled", label: "State", value: (e) => (e.row.enabled ? "on" : "off"), labelOf: (v) => (v === "on" ? "Enabled" : "Disabled") },
      ...(showInstance ? [grouping.instanceFilter] : []),
    ],
    sorts: {
      name: (e) => e.row.name,
      type: (e) => typeName(e.row.type),
      enabled: (e) => e.row.enabled,
      sent: { value: (e) => primaryOf(e).row.last_success_at ?? "", desc: true },
      ...(showInstance ? { instance: (e: FleetEntry<NotifyChannel>) => (e.all ? "" : e.instances.map((i) => i.name).join(", ")) } : {}),
    },
    groups: [...(showInstance ? [grouping.instanceGroup] : []), { key: "type", label: "Group by type", value: (e) => typeName(e.row.type) }],
    initial: { sort: { key: "name", dir: "asc" } },
  });
  // The newest stored version, so the dialog notices a change made elsewhere while it is open.
  const edited =
    editing === "new" || editing === null
      ? undefined
      : (channels.data?.find((c) => rowKey(c) === rowKey(editing)) ?? editing);
  const columns = 5 + (showInstance ? 1 : 0);

  const addButton = write && (
    <Button
      onClick={() => {
        setCopies([]);
        setEditing("new");
      }}
    >
      <Plus aria-hidden />
      Add channel
    </Button>
  );

  // Several independent copies: one Edit changes all of them.
  const targets = (e: FleetEntry<NotifyChannel>) => editTargets(e.rows, readOnlyInstances);
  /** Send test on picked copies, and the menu (Edit, per copy Edit only / Delete) of an entry on several independent instances. */
  const multiActions = (e: FleetEntry<NotifyChannel>) => {
    const own = e.rows.filter((r) => !r.fleet_managed);
    return (
      <div className="flex flex-wrap justify-end gap-1.5">
        <InstanceChooserButton
          label="Test"
          ariaLabel={`Send a test to ${e.row.name}`}
          title={`Send a test to "${e.row.name}"`}
          actionLabel="Send test"
          targets={own.map((r) => ({ ref: r._instance, name: r._instanceName, row: r, skip: writeSkip(r._instance) }))}
          run={async (r, client) => {
            const res = unwrapTest(await client.POST("/api/v1/notifications/channels/{id}/test", { params: { path: { id: r.id } } }));
            if (!res.ok) throw new Error(res.detail || "Test failed");
            return "sent";
          }}
          onFinished={() => own.forEach((r) => void invalidateChannels(r._instance))}
        />
        <CopiesMenu
          label={e.row.name}
          rows={editTargets(e.rows, readOnlyInstances)}
          onEdit={write && targets(e).length > 0 ? () => edit(targets(e)) : undefined}
          onEditOne={write ? (r) => edit([r]) : undefined}
          perCopy={(r) =>
            !deleteSkip(r._instance) && (
              <DropdownMenuItem destructive onSelect={() => setDeleting(r)}>
                <Trash2 aria-hidden />
                Delete on {r._instanceName}…
              </DropdownMenuItem>
            )
          }
        />
      </div>
    );
  };

  return (
    <>
      <InstanceBanners instances={instances} what="notification channels" />
      {channels.data && channels.data.length > 0 && write && <div className="mb-4 flex flex-wrap justify-end gap-2">{addButton}</div>}
      <QueryState
        query={channels}
        empty={
          <EmptyState
            icon={<Bell />}
            title="No channels yet"
            description="A channel is a place npme sends notifications to: e-mail, a phone app, a chat or a browser. Add one, then create a rule that uses it."
            action={addButton}
          />
        }
      >
        {() => (
          <>
            <DataTableToolbar table={table} label="Search channels" />
            {table.empty ? (
              <NoMatch table={table} what="channels" />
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
                    <SortTH table={table} sortKey="type" className="hidden sm:table-cell">
                      Type
                    </SortTH>
                    <SortTH table={table} sortKey="enabled">
                      Enabled
                    </SortTH>
                    <SortTH table={table} sortKey="sent" className="hidden md:table-cell">
                      Last sent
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
                      const { row, alone } = primaryOf(e);
                      return (
                        <InstanceProvider key={e.key} value={row._instance}>
                          <ChannelRow
                            c={row}
                            typeName={typeName}
                            instanceCell={showInstance ? <InstancesCell entry={e} total={grouping.total} /> : undefined}
                            readOnly={readOnlyInstances.has(row._instance ?? "local")}
                            onEdit={() => edit([row])}
                            onDelete={() => setDeleting(row)}
                            actions={alone ? undefined : multiActions(e)}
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
          <ChannelDialog open={editing !== null} onOpenChange={(o) => !o && setEditing(null)} channel={edited} />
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
        title={`Delete channel "${deleting?.name ?? ""}"${showInstance && deleting ? ` on ${deleting._instanceName}` : ""}?`}
        description="The stored settings are deleted; this cannot be undone. A channel that a rule uses cannot be deleted."
        confirmLabel="Delete channel"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync(deleting.id);
          toast({ title: "Channel deleted", description: deleting.name });
        }}
      />
    </>
  );
}

/** The body of a test answer (ok, detail); a problem answer throws it. */
function unwrapTest(r: { data?: { ok: boolean; detail?: string }; error?: unknown }): { ok: boolean; detail?: string } {
  if (r.error || !r.data) throw r.error ?? new Error("No answer");
  return r.data;
}
