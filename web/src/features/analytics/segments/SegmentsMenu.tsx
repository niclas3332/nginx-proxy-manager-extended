import {
  Bell,
  Bookmark,
  BookmarkPlus,
  ChevronDown,
  Pin,
  Settings2,
} from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import type { Problem } from "../../../api/client";
import { ConfirmDialog } from "../../../components/ConfirmDialog";
import { FormField } from "../../../components/FormField";
import { ProblemAlert } from "../../../components/ProblemAlert";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogFooter,
} from "../../../components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "../../../components/ui/dropdown-menu";
import { Input } from "../../../components/ui/input";
import { toast } from "../../../components/ui/toast";
import { problemCode, toProblem } from "../../../lib/problem";
import { InstanceBanners } from "../../fleet/InstanceBanners";
import {
  rowKey,
  useFleetInstances,
  useSelection,
  type ListInstance,
} from "../../fleet/lists";
import { useReadOnlyInstances } from "../../fleet/listUtil";
import { SEGMENT_PARAM, type AnalyticsState, type ChangeState } from "../state";
import {
  deleteSegment,
  segmentBody,
  updateSegment,
  useSegments,
  type FleetSegment,
} from "./api";
import {
  alertText,
  MAX_SEGMENT_NAME,
  segmentRangeNames,
  segmentSelection,
  segmentToState,
  stateToSegment,
  type Segment,
  type SegmentRange,
} from "./model";
import { SegmentDialog } from "./SegmentDialog";

function FleetBadge() {
  return (
    <Badge
      tone="accent"
      className="px-1.5 py-0 text-[11px]"
      title="Runs on every instance under All"
    >
      Fleet
    </Badge>
  );
}

/** What a saved filter holds, in one line: "3 filters · Last 7 days · pinned". */
function summary(s: Segment): string {
  const n =
    (s.filters?.length ?? 0) +
    (s.host ? 1 : 0) +
    (s.bots !== "include" ? 1 : 0);
  const parts = [
    n === 0 ? "No filters" : n === 1 ? "1 filter" : `${n} filters`,
    segmentRangeNames[s.range as SegmentRange] ?? s.range,
  ];
  if (s.pinned) parts.push("on the dashboard");
  return parts.join(" · ");
}

/** The instance of a local saved filter of another instance, next to its name (All on a controller). */
function InstanceName({ s, show }: { s: FleetSegment; show: boolean }) {
  if (!show || s.fleet) return null;
  return (
    <span className="shrink-0 truncate text-xs text-muted">
      {s._instanceName}
    </span>
  );
}

function RenameDialog({
  segment,
  onClose,
}: {
  segment: FleetSegment;
  onClose: () => void;
}) {
  const [name, setName] = useState(segment.name);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const save = async () => {
    const n = name.trim();
    if (n.length < 1 || n.length > MAX_SEGMENT_NAME) {
      setError(`Enter a name of 1 to ${MAX_SEGMENT_NAME} characters.`);
      return;
    }
    setError("");
    setProblem(null);
    setPending(true);
    try {
      await updateSegment(
        segment.id,
        { ...segmentBody(segment), name: n },
        segment._instance,
      );
      toast({ title: `Renamed to “${n}”` });
      onClose();
    } catch (e) {
      if (problemCode(e) === "segment_exists")
        setError("Another saved filter has this name.");
      else setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  };
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent title={`Rename “${segment.name}”`}>
        <form
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <FormField label="Name" required error={error}>
            <Input
              autoFocus
              maxLength={MAX_SEGMENT_NAME}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </FormField>
          <ProblemAlert problem={problem} className="mt-4" />
          <DialogFooter>
            <DialogClose asChild>
              <Button variant="secondary">Cancel</Button>
            </DialogClose>
            <Button type="submit" pending={pending}>
              Rename
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/**
 * Overwrites a saved filter with the filters of the view (conditions, host, bots, traffic, range, comparison); its
 * name, dashboard pin, alert and fleet switch stay. The change goes to the instance that stores it.
 */
async function overwriteSegment(
  s: FleetSegment,
  state: AnalyticsState,
): Promise<void> {
  const f = stateToSegment(
    state,
    Boolean(s.fleet),
    s.fleet ? null : s._instance,
  );
  if (f.hostError)
    throw {
      status: 422,
      code: "invalid_input",
      detail: f.hostError,
    } satisfies Problem;
  await updateSegment(
    s.id,
    {
      ...segmentBody(s),
      filters: f.filters,
      host: f.host,
      bots: f.bots,
      traffic: f.traffic,
      range: f.range,
      compare: f.compare,
    },
    s._instance,
  );
}

/**
 * Every saved filter with Apply, Overwrite (with the filters of the view), Edit, Rename and Delete (changes go to the instance that stores it; instances that
 * cannot take a change now keep only Apply). showInstance: name the instance of local saved filters (All).
 */
function ManageDialog({
  open,
  onOpenChange,
  list,
  instances,
  showInstance,
  onApply,
  onEdit,
  onRename,
  state,
}: {
  state: AnalyticsState;
  open: boolean;
  onOpenChange: (o: boolean) => void;
  list: FleetSegment[];
  instances: ListInstance[] | null;
  showInstance: boolean;
  onApply: (s: FleetSegment) => void;
  onEdit: (s: FleetSegment) => void;
  onRename: (s: FleetSegment) => void;
}) {
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const readOnly = useReadOnlyInstances(instances);
  const [overwriting, setOverwriting] = useState<string | null>(null);
  const overwrite = async (s: FleetSegment) => {
    setProblem(null);
    setOverwriting(rowKey(s));
    try {
      await overwriteSegment(s, state);
      toast({ title: `“${s.name}” now holds the current filters` });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setOverwriting(null);
    }
  };
  const remove = async (s: FleetSegment) => {
    setProblem(null);
    setPending(true);
    try {
      await deleteSegment(s.id, s._instance);
      toast({ title: `Saved filter “${s.name}” deleted` });
    } catch (e) {
      setProblem(toProblem(e));
      throw e;
    } finally {
      setPending(false);
    }
  };
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        wide
        title="Saved filters"
        description={
          showInstance
            ? "Shared by every admin of the instance that stores them; fleet ones are stored on this controller. Changes are recorded in the audit log of that instance."
            : "Shared by every admin of this instance. Changes are recorded in the audit log."
        }
      >
        <InstanceBanners instances={instances} what="saved filters" />
        <ProblemAlert problem={problem} className="mb-3" />
        {list.length === 0 ? (
          <p className="text-sm text-muted">No saved filters yet.</p>
        ) : (
          <ul className="divide-y divide-line">
            {list.map((s) => (
              <li
                key={rowKey(s)}
                className="flex flex-wrap items-center gap-x-3 gap-y-2 py-3 first:pt-0 last:pb-0"
              >
                <div className="min-w-0 flex-1">
                  <p className="flex items-center gap-2 text-sm font-medium">
                    <span className="truncate">{s.name}</span>
                    {s.fleet && <FleetBadge />}
                    <InstanceName s={s} show={showInstance} />
                  </p>
                  <p className="mt-0.5 text-[13px] text-muted">{summary(s)}</p>
                  {s.alert?.enabled && (
                    <p className="mt-0.5 flex items-center gap-1 text-[13px] text-muted">
                      <Bell className="size-3.5" aria-hidden />
                      Alert: {alertText(s.alert)}
                    </p>
                  )}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => onApply(s)}
                  >
                    Apply
                  </Button>
                  {!readOnly.has(s._instance ?? "local") && (
                    <>
                      <Button
                        size="sm"
                        variant="secondary"
                        title="Store the filters, range and traffic of this view in it (name, pin and alert stay)"
                        pending={overwriting === rowKey(s)}
                        disabled={overwriting !== null}
                        onClick={() => void overwrite(s)}
                      >
                        Overwrite
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => onEdit(s)}
                      >
                        Edit
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => onRename(s)}
                      >
                        Rename
                      </Button>
                      <ConfirmDialog
                        trigger={
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-danger"
                          >
                            Delete
                          </Button>
                        }
                        title={`Delete saved filter “${s.name}”?`}
                        description={
                          s.pinned || s.alert?.enabled
                            ? "Its dashboard card and its alert go away too. An open alert is resolved."
                            : "The filters of the views stay as they are."
                        }
                        confirmLabel="Delete"
                        destructive
                        onConfirm={() => remove(s)}
                        pending={pending}
                        problem={problem}
                      />
                    </>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </DialogContent>
    </Dialog>
  );
}

/**
 * "Saved" next to the filter builder: apply a saved filter (filters, own traffic, range; on a fleet controller a local
 * one names the instance that stores it as the hint ?on=, never switching the selection; a fleet one has no hint), save the current filters, and manage
 * them. Under All it lists the saved filters of every instance. It also opens ?segment=<id> (links from the dashboard
 * and from alert notifications) and removes the parameter.
 */
export function SegmentsMenu({
  state,
  onChange,
}: {
  state: AnalyticsState;
  onChange: ChangeState;
}) {
  const { query, instances, allowed, canWrite } = useSegments();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const showInstance = fleet.isController && sel.value === "all";
  const [sp] = useSearchParams();
  const param = sp.get(SEGMENT_PARAM);
  const [saving, setSaving] = useState(false);
  const [managing, setManaging] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [renaming, setRenaming] = useState<string | null>(null);
  const list = query.data;
  const apply = (s: FleetSegment, replace = false) =>
    onChange(segmentToState(s, state), {
      instance: segmentSelection(s, fleet.isController),
      replace,
    });

  // ?segment=<id>: applied once the list is there (and the instance list, which decides the selector).
  const ready =
    !fleet.loading && (!allowed || list !== undefined || query.isError);
  useEffect(() => {
    if (!param || !ready) return;
    const s = list?.find((x) => x.id === param);
    if (s) {
      onChange(segmentToState(s, state), {
        instance: segmentSelection(s, fleet.isController),
        replace: true,
      });
      return;
    }
    onChange(state, { replace: true });
    toast({
      title: allowed
        ? "This saved filter no longer exists"
        : "Saved filters need the analytics:read permission on all hosts",
      tone: "warn",
    });
  }, [param, ready, list, allowed, state, onChange, fleet.isController]);

  if (!allowed) return null;
  const edited = editing ? list?.find((s) => rowKey(s) === editing) : undefined;
  const renamed = renaming
    ? list?.find((s) => rowKey(s) === renaming)
    : undefined;

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="secondary" size="sm" className="h-8">
            <Bookmark aria-hidden />
            Saved
            {list && list.length > 0 && (
              <span className="text-muted tabular-nums">{list.length}</span>
            )}
            <ChevronDown aria-hidden />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent
          align="start"
          className="max-h-96 w-72 overflow-y-auto"
        >
          <DropdownMenuLabel>Saved filters</DropdownMenuLabel>
          {query.isPending && (
            <DropdownMenuItem disabled>Loading…</DropdownMenuItem>
          )}
          {query.isError && (
            <DropdownMenuItem disabled>
              Could not load the saved filters.
            </DropdownMenuItem>
          )}
          {list?.length === 0 && (
            <DropdownMenuItem disabled>No saved filters yet.</DropdownMenuItem>
          )}
          {list?.map((s) => (
            <DropdownMenuItem
              key={rowKey(s)}
              onSelect={() => apply(s)}
              title={summary(s)}
            >
              <span className="min-w-0 flex-1 truncate">{s.name}</span>
              <InstanceName s={s} show={showInstance} />
              {s.pinned && <Pin aria-label="On the dashboard" />}
              {s.alert?.enabled && <Bell aria-label="Has an alert" />}
              {s.fleet && <FleetBadge />}
            </DropdownMenuItem>
          ))}
          {canWrite && (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => setSaving(true)}>
                <BookmarkPlus aria-hidden />
                Save current filters…
              </DropdownMenuItem>
              {list && list.length > 0 && (
                <DropdownMenuItem onSelect={() => setManaging(true)}>
                  <Settings2 aria-hidden />
                  Overwrite, edit, rename or delete…
                </DropdownMenuItem>
              )}
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      <SegmentDialog open={saving} onOpenChange={setSaving} state={state} />
      {edited && (
        <SegmentDialog
          open
          onOpenChange={(o) => !o && setEditing(null)}
          state={state}
          segment={edited}
        />
      )}
      {renamed && (
        <RenameDialog segment={renamed} onClose={() => setRenaming(null)} />
      )}
      <ManageDialog
        open={managing}
        onOpenChange={setManaging}
        list={list ?? []}
        instances={instances}
        showInstance={showInstance}
        state={state}
        onApply={(s) => {
          setManaging(false);
          apply(s);
        }}
        onEdit={(s) => setEditing(rowKey(s))}
        onRename={(s) => setRenaming(rowKey(s))}
      />
    </>
  );
}
