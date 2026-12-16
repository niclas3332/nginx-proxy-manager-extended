// Before/after comparison of audit details. Everything here works on parsed JSON and returns text; the page renders
// it as text (never as HTML).

/** The value the API puts in place of a hidden snippet (audit entries for callers without hosts:snippets). */
export const redactedValue = "(hidden)";

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Leaves of a value as dotted path → JSON text. Arrays and empty objects are leaves (compared as wholes). */
function leaves(v: unknown, path: string, out: Map<string, string>): void {
  if (isPlainObject(v) && Object.keys(v).length > 0) {
    for (const [k, child] of Object.entries(v)) leaves(child, path ? `${path}.${k}` : k, out);
    return;
  }
  if (v !== undefined) out.set(path, JSON.stringify(v));
}

/**
 * Dotted paths of the leaves that differ between before and after: changed, added and removed values.
 * Arrays are compared as wholes. changedKeys({a:1,b:{c:2}}, {a:1,b:{c:3},d:4}) → ["b.c", "d"].
 */
export function changedKeys(before: unknown, after: unknown): string[] {
  const a = new Map<string, string>();
  const b = new Map<string, string>();
  leaves(before, "", a);
  leaves(after, "", b);
  const out: string[] = [];
  for (const [k, v] of a) if (b.get(k) !== v) out.push(k);
  for (const k of b.keys()) if (!a.has(k)) out.push(k);
  return out;
}

/**
 * One line of pretty-printed JSON. path = dotted path of the leaf the line belongs to ("" for lines of objects that
 * have children, which are never highlighted). redacted = the value was hidden by the server.
 */
export type JsonLine = { text: string; path: string; redacted: boolean };

/** Pretty-prints a value (2 spaces, like JSON.stringify) and tags each line with the leaf path it shows. */
export function jsonLines(value: unknown): JsonLine[] {
  const out: JsonLine[] = [];
  const walk = (v: unknown, path: string, prefix: string, depth: number, comma: string) => {
    const pad = "  ".repeat(depth);
    if (isPlainObject(v) && Object.keys(v).length > 0) {
      out.push({ text: `${pad}${prefix}{`, path: "", redacted: false });
      const entries = Object.entries(v).filter(([, c]) => c !== undefined);
      entries.forEach(([k, c], i) =>
        walk(c, path ? `${path}.${k}` : k, `${JSON.stringify(k)}: `, depth + 1, i < entries.length - 1 ? "," : ""),
      );
      out.push({ text: `${pad}}${comma}`, path: "", redacted: false });
      return;
    }
    // Leaves: arrays print over several lines, all tagged with the array's path.
    const lines = (JSON.stringify(v, null, 2) ?? "null").split("\n");
    lines.forEach((l, i) =>
      out.push({
        text: `${i === 0 ? pad + prefix : pad}${l}${i === lines.length - 1 ? comma : ""}`,
        path,
        redacted: v === redactedValue,
      }),
    );
  };
  walk(value, "", "", 0, "");
  return out;
}
