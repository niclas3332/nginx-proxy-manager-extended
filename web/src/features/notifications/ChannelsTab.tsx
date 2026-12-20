import { Bell, MoreHorizontal, Pencil, Plus, Send, Trash2 } from "lucide-react";
import { useState } from "react";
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
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, useInstance } from "../fleet/instance";
import { InstanceGroupSelect, InstanceRows, useGroupedByInstance, useReadOnlyInstances } from "../fleet/listUtil";
import { rowKey, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { SharedBadge } from "../fleet/ShareCard";
import {
  channelsQuery,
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
  showInstance,
  readOnly,
  onEdit,
  onDelete,
}: {
  c: Row;
  typeName: (id: string) => string;
  showInstance: boolean;
  readOnly: boolean;
  onEdit: () => void;
  onDelete: () => void;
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
            {/* Browsers subscribe on the admin domain of their own instance; the list of another instance is read-only here.
                The browsers of a shared channel are managed on the controller (409 fleet_managed here). */}
            {inst === null && <WebPushDevices channel={c} write={write && !c.fleet_managed} />}
          </>
        )}
      </TD>
      {showInstance && (
        <TD className="max-w-28 sm:max-w-40">
          <span className="block truncate text-[13px]">{c._instanceName}</span>
        </TD>
      )}
      <TD className="hidden sm:table-cell">{typeName(c.type)}</TD>
      <TD>
        <Switch
          checked={c.enabled}
          disabled={!write || c.fleet_managed || toggle.isPending}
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
        {c.fleet_managed ? (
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
 * The channels of the selected instance; with All on a controller those of every instance in one list (instance
 * column, copies shared by the controller marked). Add asks "Runs on" under All; edit, test and delete work on the
 * row's instance.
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
  const grouped = useGroupedByInstance();
  const showInstance = fleet.isController && selection.value === "all";
  const types = useChannelTypes();
  const [editing, setEditing] = useState<Row | "new" | null>(null);
  const [deleting, setDeleting] = useState<Row | null>(null);
  const del = useDeleteChannel(deleting ? deleting._instance : null);
  const write = can("notifications:write");
  const typeName = (id: string) =>
    types.data?.find((t) => t.id === id)?.name ?? id;
  // The newest stored version, so the dialog notices a change made elsewhere while it is open.
  const edited =
    editing === "new" || editing === null
      ? undefined
      : (channels.data?.find((c) => rowKey(c) === rowKey(editing)) ?? editing);
  const columns = 5 + (showInstance ? 1 : 0);

  const addButton = write && (
    <Button onClick={() => setEditing("new")}>
      <Plus aria-hidden />
      Add channel
    </Button>
  );

  return (
    <>
      <InstanceBanners instances={instances} what="notification channels" />
      {((channels.data && channels.data.length > 0 && write) || fleet.isController) && (
        <div className="mb-4 flex flex-wrap justify-end gap-2">
          <InstanceGroupSelect />
          {channels.data && channels.data.length > 0 && addButton}
        </div>
      )}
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
        {(list) => (
          <Table>
            <THead>
              <tr>
                <TH>Name</TH>
                {showInstance && <TH>Instance</TH>}
                <TH className="hidden sm:table-cell">Type</TH>
                <TH>Enabled</TH>
                <TH className="hidden md:table-cell">Last sent</TH>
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
                row={(c) => (
                  <InstanceProvider key={rowKey(c)} value={c._instance}>
                    <ChannelRow
                      c={c}
                      typeName={typeName}
                      showInstance={showInstance}
                      readOnly={readOnlyInstances.has(c._instance ?? "local")}
                      onEdit={() => setEditing(c)}
                      onDelete={() => setDeleting(c)}
                    />
                  </InstanceProvider>
                )}
              />
            </TBody>
          </Table>
        )}
      </QueryState>

      <InstanceProvider value={editing === null || editing === "new" ? null : editing._instance}>
        <ChannelDialog
          open={editing !== null}
          onOpenChange={(o) => !o && setEditing(null)}
          channel={edited}
        />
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
