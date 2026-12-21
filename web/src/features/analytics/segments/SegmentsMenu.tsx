import { Bell, Bookmark, BookmarkPlus, ChevronDown, Pin, Settings2 } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import type { Problem } from "../../../api/client";
import { ConfirmDialog } from "../../../components/ConfirmDialog";
import { FormField } from "../../../components/FormField";
import { ProblemAlert } from "../../../components/ProblemAlert";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../../components/ui/dialog";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from "../../../components/ui/dropdown-menu";
import { Input } from "../../../components/ui/input";
import { toast } from "../../../components/ui/toast";
import { problemCode, toProblem } from "../../../lib/problem";
import { useFleetInstances } from "../../fleet/lists";
import { SEGMENT_PARAM, type AnalyticsState, type ChangeState } from "../state";
import { deleteSegment, segmentBody, updateSegment, useSegments } from "./api";
import { alertText, MAX_SEGMENT_NAME, segmentRangeNames, segmentSelection, segmentToState, type Segment, type SegmentRange } from "./model";
import { SegmentDialog } from "./SegmentDialog";

function FleetBadge() {
  return (
    <Badge tone="accent" className="px-1.5 py-0 text-[11px]" title="Runs on every instance under All">
      Fleet
    </Badge>
  );
}

/** What a saved filter holds, in one line: "3 filters · Last 7 days · pinned". */
function summary(s: Segment): string {
  const n = (s.filters?.length ?? 0) + (s.host ? 1 : 0) + (s.bots !== "include" ? 1 : 0);
  const parts = [n === 0 ? "No filters" : n === 1 ? "1 filter" : `${n} filters`, segmentRangeNames[s.range as SegmentRange] ?? s.range];
  if (s.pinned) parts.push("on the dashboard");
  return parts.join(" · ");
}

function RenameDialog({ segment, onClose }: { segment: Segment; onClose: () => void }) {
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
      await updateSegment(segment.id, { ...segmentBody(segment), name: n });
      toast({ title: `Renamed to “${n}”` });
      onClose();
    } catch (e) {
      if (problemCode(e) === "segment_exists") setError("Another saved filter has this name.");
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
            <Input autoFocus maxLength={MAX_SEGMENT_NAME} value={name} onChange={(e) => setName(e.target.value)} />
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

/** Every saved filter with Apply, Edit, Rename and Delete. */
function ManageDialog({
  open,
  onOpenChange,
  list,
  onApply,
  onEdit,
  onRename,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  list: Segment[];
  onApply: (s: Segment) => void;
  onEdit: (s: Segment) => void;
  onRename: (s: Segment) => void;
}) {
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const remove = async (s: Segment) => {
    setProblem(null);
    setPending(true);
    try {
      await deleteSegment(s.id);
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
      <DialogContent wide title="Saved filters" description="Shared by every admin of this instance. Changes are recorded in the audit log.">
        {list.length === 0 ? (
          <p className="text-sm text-muted">No saved filters yet.</p>
        ) : (
          <ul className="divide-y divide-line">
            {list.map((s) => (
              <li key={s.id} className="flex flex-wrap items-center gap-x-3 gap-y-2 py-3 first:pt-0 last:pb-0">
                <div className="min-w-0 flex-1">
                  <p className="flex items-center gap-2 text-sm font-medium">
                    <span className="truncate">{s.name}</span>
                    {s.fleet && <FleetBadge />}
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
                  <Button size="sm" variant="secondary" onClick={() => onApply(s)}>
                    Apply
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => onEdit(s)}>
                    Edit
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => onRename(s)}>
                    Rename
                  </Button>
                  <ConfirmDialog
                    trigger={
                      <Button size="sm" variant="ghost" className="text-danger">
                        Delete
                      </Button>
                    }
                    title={`Delete saved filter “${s.name}”?`}
                    description={s.pinned || s.alert?.enabled ? "Its dashboard card and its alert go away too. An open alert is resolved." : "The filters of the views stay as they are."}
                    confirmLabel="Delete"
                    destructive
                    onConfirm={() => remove(s)}
                    pending={pending}
                    problem={problem}
                  />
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
 * one switches to this instance, a fleet one to All), save the current filters, and manage them. It also opens
 * ?segment=<id> (links from the dashboard and from alert notifications) and removes the parameter.
 */
export function SegmentsMenu({ state, onChange }: { state: AnalyticsState; onChange: ChangeState }) {
  const { query, allowed, canWrite } = useSegments();
  const fleet = useFleetInstances();
  const [sp] = useSearchParams();
  const param = sp.get(SEGMENT_PARAM);
  const [saving, setSaving] = useState(false);
  const [managing, setManaging] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [renaming, setRenaming] = useState<string | null>(null);
  const list = query.data;
  const apply = (s: Segment, replace = false) => onChange(segmentToState(s, state), { instance: segmentSelection(s, fleet.isController), replace });

  // ?segment=<id>: applied once the list is there (and the instance list, which decides the selector).
  const ready = !fleet.loading && (!allowed || list !== undefined || query.isError);
  useEffect(() => {
    if (!param || !ready) return;
    const s = list?.find((x) => x.id === param);
    if (s) {
      onChange(segmentToState(s, state), { instance: segmentSelection(s, fleet.isController), replace: true });
      return;
    }
    onChange(state, { replace: true });
    toast({ title: allowed ? "This saved filter no longer exists" : "Saved filters need the analytics:read permission on all hosts", tone: "warn" });
  }, [param, ready, list, allowed, state, onChange, fleet.isController]);

  if (!allowed) return null;
  const edited = editing ? list?.find((s) => s.id === editing) : undefined;
  const renamed = renaming ? list?.find((s) => s.id === renaming) : undefined;

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="secondary" size="sm" className="h-8">
            <Bookmark aria-hidden />
            Saved
            {list && list.length > 0 && <span className="text-muted tabular-nums">{list.length}</span>}
            <ChevronDown aria-hidden />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="max-h-96 w-72 overflow-y-auto">
          <DropdownMenuLabel>Saved filters</DropdownMenuLabel>
          {query.isPending && <DropdownMenuItem disabled>Loading…</DropdownMenuItem>}
          {query.isError && <DropdownMenuItem disabled>Could not load the saved filters.</DropdownMenuItem>}
          {list?.length === 0 && <DropdownMenuItem disabled>No saved filters yet.</DropdownMenuItem>}
          {list?.map((s) => (
            <DropdownMenuItem key={s.id} onSelect={() => apply(s)} title={summary(s)}>
              <span className="min-w-0 flex-1 truncate">{s.name}</span>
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
                  Edit, rename or delete…
                </DropdownMenuItem>
              )}
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      <SegmentDialog open={saving} onOpenChange={setSaving} state={state} />
      {edited && <SegmentDialog open onOpenChange={(o) => !o && setEditing(null)} state={state} segment={edited} />}
      {renamed && <RenameDialog segment={renamed} onClose={() => setRenaming(null)} />}
      <ManageDialog
        open={managing}
        onOpenChange={setManaging}
        list={list ?? []}
        onApply={(s) => {
          setManaging(false);
          apply(s);
        }}
        onEdit={(s) => setEditing(s.id)}
        onRename={(s) => setRenaming(s.id)}
      />
    </>
  );
}
