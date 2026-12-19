import { BellRing, MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react";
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
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useHosts } from "../hosts/api";
import {
  useChannels,
  useDeleteRule,
  useEventTypes,
  useRules,
  useToggleRule,
  type NotifyRule,
} from "./api";
import { repeatLabel, RuleDialog } from "./RuleDialog";

export function RulesTab() {
  const can = useCan();
  const rules = useRules();
  const events = useEventTypes();
  const channels = useChannels();
  const hosts = useHosts(can("hosts:read"));
  const toggle = useToggleRule();
  const del = useDeleteRule();
  const [editing, setEditing] = useState<NotifyRule | "new" | null>(null);
  const [deleting, setDeleting] = useState<NotifyRule | null>(null);
  const write = can("notifications:write");
  const remove = can("notifications:delete");
  const eventName = (id: string) =>
    id === "*"
      ? "All events"
      : (events.data?.find((e) => e.id === id)?.name ?? id);
  const channelName = (id: string) =>
    channels.data?.find((c) => c.id === id)?.name ?? id;
  // Without permission to read hosts the IDs are shown; a stored ID whose host is gone is a deleted host.
  const hostName = (id: string) =>
    hosts.data
      ? (hosts.data.find((h) => h.id === id)?.name ?? "deleted host")
      : id;
  const edited =
    editing === "new" || editing === null
      ? undefined
      : (rules.data?.find((r) => r.id === editing.id) ?? editing);

  const addButton = write && (
    <Button onClick={() => setEditing("new")}>
      <Plus aria-hidden />
      Add rule
    </Button>
  );

  return (
    <>
      {rules.data && rules.data.length > 0 && write && (
        <div className="mb-4 flex justify-end">{addButton}</div>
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
              {[...list]
                .sort((a, b) => a.name.localeCompare(b.name))
                .map((r) => (
                  <TR key={r.id}>
                    <TD className="max-w-40 font-medium">
                      <span className="block truncate">{r.name}</span>
                      {r.fleet_managed && (
                        <Badge tone="accent" className="mt-1">
                          Shared by controller
                        </Badge>
                      )}
                    </TD>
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
                        <span className="text-[13px]">
                          {(r.host_ids ?? []).map(hostName).join(", ")}
                        </span>
                      )}
                    </TD>
                    <TD className="hidden max-w-48 sm:table-cell">
                      <span className="text-[13px]">
                        {(r.channel_ids ?? []).map(channelName).join(", ")}
                      </span>
                    </TD>
                    <TD className="hidden whitespace-nowrap lg:table-cell">
                      {repeatLabel(r.repeat_minutes)}
                    </TD>
                    <TD className="hidden whitespace-nowrap lg:table-cell">
                      {r.quiet_start && r.quiet_end ? (
                        `${r.quiet_start}–${r.quiet_end}`
                      ) : (
                        <span className="text-xs text-muted">–</span>
                      )}
                    </TD>
                    <TD>
                      <Switch
                        checked={r.enabled}
                        disabled={!write || r.fleet_managed || toggle.isPending}
                        aria-label={`${r.name} enabled`}
                        onCheckedChange={(enabled) =>
                          toggle.mutate(
                            { rule: r, enabled },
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
                              <Button
                                variant="ghost"
                                size="icon"
                                className="size-8"
                                aria-label={`Actions for ${r.name}`}
                              >
                                <MoreHorizontal aria-hidden />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              {write && (
                                <DropdownMenuItem
                                  onSelect={() => setEditing(r)}
                                >
                                  <Pencil aria-hidden />
                                  Edit
                                </DropdownMenuItem>
                              )}
                              {remove && (
                                <>
                                  {write && <DropdownMenuSeparator />}
                                  <DropdownMenuItem
                                    destructive
                                    onSelect={() => setDeleting(r)}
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

      <RuleDialog
        open={editing !== null}
        onOpenChange={(o) => !o && setEditing(null)}
        rule={edited}
      />
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete rule "${deleting?.name ?? ""}"?`}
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
