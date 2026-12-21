// Per-instance notes and instance lists without repetition: a note (a reason, a warning) that is the same on several
// instances is shown once with the instances that have it, and a list of every instance of the selection reads
// "All instances" instead of every name. Pure helpers; the component is InstanceNotes.tsx.

/** A note of one instance. */
export type InstanceNote = { name: string; text: string };

/** One text with the instances that have it (in the order of their first note). */
export type NoteGroup = { text: string; names: string[] };

/**
 * Groups per-instance notes by identical text (trimmed). Groups keep the order of their first note; an instance is
 * listed once per text. Empty texts are dropped.
 */
export function groupNotes(notes: readonly InstanceNote[]): NoteGroup[] {
  const out: NoteGroup[] = [];
  const byText = new Map<string, NoteGroup>();
  for (const n of notes) {
    const text = n.text.trim();
    if (text === "") continue;
    let g = byText.get(text);
    if (!g) {
      g = { text, names: [] };
      byText.set(text, g);
      out.push(g);
    }
    if (!g.names.includes(n.name)) g.names.push(n.name);
  }
  return out;
}

/** The names cover every instance of the selection (total > 1). */
export function coversAll(names: readonly string[], total: number): boolean {
  return total > 1 && new Set(names).size >= total;
}

/**
 * Short label of a set of instances: "All instances" when names cover every instance of the selection (total), else
 * the names ("npme, Hetzner").
 */
export function instanceSetLabel(names: readonly string[], total: number): string {
  return coversAll(names, total) ? "All instances" : names.join(", ");
}

/** The same inside a sentence: "all instances" or "npme, Hetzner" ("Detection is off on all instances"). */
export function instanceSetText(names: readonly string[], total: number): string {
  return coversAll(names, total) ? "all instances" : names.join(", ");
}

/** The line under a grouped note: "On all instances" or "On npme, Hetzner". */
export function onInstancesText(names: readonly string[], total: number): string {
  return `On ${instanceSetText(names, total)}`;
}
