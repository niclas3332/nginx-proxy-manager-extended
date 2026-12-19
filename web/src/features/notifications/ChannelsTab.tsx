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
import {
  useChannels,
  useChannelTypes,
  useDeleteChannel,
  useTestChannel,
  useToggleChannel,
  type NotifyChannel,
} from "./api";
import { ChannelDialog } from "./ChannelDialog";
import { WebPushDevices } from "./WebPushDevices";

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

export function ChannelsTab() {
  const can = useCan();
  const channels = useChannels();
  const types = useChannelTypes();
  const toggle = useToggleChannel();
  const test = useTestChannel();
  const del = useDeleteChannel();
  const [editing, setEditing] = useState<NotifyChannel | "new" | null>(null);
  const [deleting, setDeleting] = useState<NotifyChannel | null>(null);
  const write = can("notifications:write");
  const remove = can("notifications:delete");
  const typeName = (id: string) =>
    types.data?.find((t) => t.id === id)?.name ?? id;
  // The newest stored version, so the dialog notices a change made elsewhere while it is open.
  const edited =
    editing === "new" || editing === null
      ? undefined
      : (channels.data?.find((c) => c.id === editing.id) ?? editing);

  const sendTest = (c: NotifyChannel) =>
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

  const addButton = write && (
    <Button onClick={() => setEditing("new")}>
      <Plus aria-hidden />
      Add channel
    </Button>
  );

  return (
    <>
      {channels.data && channels.data.length > 0 && write && (
        <div className="mb-4 flex justify-end">{addButton}</div>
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
                <TH className="hidden sm:table-cell">Type</TH>
                <TH>Enabled</TH>
                <TH className="hidden md:table-cell">Last sent</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              {[...list]
                .sort((a, b) => a.name.localeCompare(b.name))
                .map((c) => (
                  <TR key={c.id}>
                    <TD className="max-w-48 sm:max-w-60">
                      <span className="block truncate font-medium">
                        {c.name}
                      </span>
                      {c.fleet_managed && (
                        <Badge tone="accent" className="mt-1">
                          Shared by controller
                        </Badge>
                      )}
                      <span className="mt-0.5 block truncate text-xs text-muted sm:hidden">
                        {typeName(c.type)}
                      </span>
                      {c.type === "webpush" && (
                        <>
                          <Badge className="mt-1">
                            {(c.subscriptions ?? []).length === 1
                              ? "1 browser"
                              : `${(c.subscriptions ?? []).length} browsers`}
                          </Badge>
                          {/* the browsers of a shared channel are managed on the controller (409 fleet_managed here) */}
                          <WebPushDevices channel={c} write={write && !c.fleet_managed} />
                        </>
                      )}
                    </TD>
                    <TD className="hidden sm:table-cell">{typeName(c.type)}</TD>
                    <TD>
                      <Switch
                        checked={c.enabled}
                        disabled={!write || c.fleet_managed || toggle.isPending}
                        aria-label={`${c.name} enabled`}
                        onCheckedChange={(enabled) =>
                          toggle.mutate(
                            { channel: c, enabled },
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
                                  <DropdownMenuItem
                                    disabled={test.isPending}
                                    onSelect={() => sendTest(c)}
                                  >
                                    <Send aria-hidden />
                                    {test.isPending && test.variables === c.id
                                      ? "Sending…"
                                      : "Send test"}
                                  </DropdownMenuItem>
                                  <DropdownMenuItem
                                    onSelect={() => setEditing(c)}
                                  >
                                    <Pencil aria-hidden />
                                    Edit
                                  </DropdownMenuItem>
                                </>
                              )}
                              {remove && (
                                <>
                                  {write && <DropdownMenuSeparator />}
                                  <DropdownMenuItem
                                    destructive
                                    onSelect={() => setDeleting(c)}
                                  >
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
                ))}
            </TBody>
          </Table>
        )}
      </QueryState>

      <ChannelDialog
        open={editing !== null}
        onOpenChange={(o) => !o && setEditing(null)}
        channel={edited}
      />
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete channel "${deleting?.name ?? ""}"?`}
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
