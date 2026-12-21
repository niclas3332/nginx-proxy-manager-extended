// Identical entries on several instances (one grouped row of a fleet list): one "Edit" changes all of them, or the
// original when the others are copies the fleet shares from it; "Edit only on one instance…" in the row's menu opens
// one copy. An edit dialog reads the other copies with useCopies and saves the same change on them (saveOnCopies).
//
//   const t = editTargets(entry.rows);           // the original, or every independent copy
//   setEditing(t[0]); setCopies(copiesOf(t.slice(1)));
//   <CopiesProvider value={copies}><XDialog … /></CopiesProvider>
//   in the dialog: const copies = useCopies(); … await save(body, id, inst); await saveOnCopies(copies, (c) => save(body, c.id, c.ref));
import { MoreHorizontal, Pencil } from "lucide-react";
import { createContext, useContext, type ReactNode } from "react";
import { Button } from "../../components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import { toProblem } from "../../lib/problem";
import type { InstanceRef } from "./context";
import { useInstance } from "./instance";
import { useFleetInstances, type Tagged } from "./lists";
import { groupNotes, instanceSetText } from "./notes";

/** One copy of an entry: its instance, its ID there and its row (for mergeChanged). */
export type Copy = { ref: InstanceRef; id: string; name: string; row?: unknown };

const CopiesContext = createContext<Copy[]>([]);

/** The other copies an edit dialog also saves (empty: only the dialog's own entry). */
export const CopiesProvider = CopiesContext.Provider;

export function useCopies(): Copy[] {
  return useContext(CopiesContext);
}

export function copiesOf<T extends { id: string }>(rows: Tagged<T>[]): Copy[] {
  return rows.map((r) => ({ ref: r._instance, id: r.id, name: r._instanceName, row: r }));
}

/**
 * The rows one "Edit" of a grouped entry changes: the copies that are not fleet-managed (a shared original changes
 * its copies itself; independent identical copies are all changed), without the instances that cannot be written.
 */
export function editTargets<T>(rows: Tagged<T>[], readOnly?: Set<string>): Tagged<T>[] {
  return rows.filter((r) => !(r as { fleet_managed?: boolean }).fleet_managed && !readOnly?.has(r._instance ?? "local"));
}

/**
 * Saves the change on the other copies (after the dialog's own entry was saved). Every copy is tried; failures throw
 * one error that names each instance with its problem (the dialog stays open, a retry saves all again).
 */
export async function saveOnCopies(copies: Copy[], save: (c: Copy) => Promise<unknown>, savedOn?: string): Promise<void> {
  if (copies.length === 0) return;
  const results = await Promise.allSettled(copies.map((c) => save(c)));
  // The same problem on several copies is named once: "Not saved on Hetzner, vicki: <detail>".
  const failed = groupNotes(
    copies.flatMap((c, i) => {
      const r = results[i];
      if (r.status === "fulfilled") return [];
      const p = toProblem(r.reason);
      return [{ name: c.name, text: p.detail || p.title || p.code || "failed" }];
    }),
  ).map((g) => `${g.names.join(", ")}: ${g.text}`);
  if (failed.length === 0) return;
  const ok = copies.filter((_, i) => results[i].status === "fulfilled").map((c) => c.name);
  const saved = [savedOn, ...ok].filter(Boolean);
  throw new Error(`${saved.length > 0 ? `Saved on ${saved.join(", ")}. ` : ""}Not saved on ${failed.join("; ")}. Save again to retry.`);
}

/** The scope line of an edit dialog with copies: where a save goes. Nothing without copies. */
export function CopiesScope() {
  const copies = useCopies();
  const inst = useInstance();
  const fleet = useFleetInstances();
  if (copies.length === 0) return null;
  const names = [fleet.nameOf(inst), ...copies.map((c) => c.name)];
  return (
    <p className="text-[13px]">
      <span className="text-muted">Saves to: </span>
      <span className="font-medium">
        all {names.length} identical copies ({instanceSetText(names, fleet.instances.length + 1)})
      </span>
      <span className="text-muted"> — to change only one, use “Edit only on one instance…” in the row's menu</span>
    </p>
  );
}

/**
 * The ⋯ menu of a grouped row: "Edit" (every copy, or the original), "Edit only on <instance>…" per copy, and extra
 * per-copy actions (perCopy, for example "Delete on vicki…").
 */
export function CopiesMenu<T>({
  label,
  rows,
  onEdit,
  onEditOne,
  perCopy,
}: {
  /** Name of the entry (screen readers). */
  label: string;
  /** The copies the user may change. */
  rows: Tagged<T>[];
  onEdit?: () => void;
  onEditOne?: (row: Tagged<T>) => void;
  perCopy?: (row: Tagged<T>) => ReactNode;
}) {
  if (rows.length === 0 || (!onEdit && !onEditOne && !perCopy)) return null;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${label}`}>
          <MoreHorizontal aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {onEdit && (
          <DropdownMenuItem onSelect={onEdit}>
            <Pencil aria-hidden />
            Edit
          </DropdownMenuItem>
        )}
        {rows.map((r) => {
          const one = onEditOne && rows.length > 1;
          const extra = perCopy?.(r);
          if (!one && !extra) return null;
          return (
            <div key={r._instance ?? "local"}>
              <DropdownMenuSeparator />
              <DropdownMenuLabel>On {r._instanceName}</DropdownMenuLabel>
              {one && (
                <DropdownMenuItem onSelect={() => onEditOne(r)}>
                  <Pencil aria-hidden />
                  Edit only on {r._instanceName}…
                </DropdownMenuItem>
              )}
              {extra}
            </div>
          );
        })}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
