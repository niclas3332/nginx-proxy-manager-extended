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
 * Why a value is not shown: "hidden" = the server hid it for this caller (snippets without hosts:snippets),
 * "not recorded" = a password field, which npme never writes to the audit log (it shows up empty).
 */
export type Redaction = "hidden" | "not recorded";

/**
 * One line of pretty-printed JSON. path = dotted path of the leaf the line belongs to ("" for lines of objects that
 * have children, which are never highlighted). redacted = the line's value is not the real value.
 */
export type JsonLine = { text: string; path: string; redacted: Redaction | null };

// Password fields of access list users ("Password", "PasswordHash"); also inside arrays, so matched on the line text.
const passwordLine = /^\s*"(password|password_?hash)": /i;

function redaction(text: string, v: unknown): Redaction | null {
  if (passwordLine.test(text)) return "not recorded";
  return v === redactedValue ? "hidden" : null;
}

/** Pretty-prints a value (2 spaces, like JSON.stringify) and tags each line with the leaf path it shows. */
export function jsonLines(value: unknown): JsonLine[] {
  const out: JsonLine[] = [];
  const walk = (v: unknown, path: string, prefix: string, depth: number, comma: string) => {
    const pad = "  ".repeat(depth);
    if (isPlainObject(v) && Object.keys(v).length > 0) {
      out.push({ text: `${pad}${prefix}{`, path: "", redacted: null });
      const entries = Object.entries(v).filter(([, c]) => c !== undefined);
      entries.forEach(([k, c], i) =>
        walk(c, path ? `${path}.${k}` : k, `${JSON.stringify(k)}: `, depth + 1, i < entries.length - 1 ? "," : ""),
      );
      out.push({ text: `${pad}}${comma}`, path: "", redacted: null });
      return;
    }
    // Multi-line strings (nginx snippets) print one line per text line instead of one long line with "\n".
    if (typeof v === "string" && v.includes("\n")) {
      const parts = v.split("\n").map((t) => JSON.stringify(t).slice(1, -1));
      parts.forEach((t, i) =>
        out.push({
          text: `${i === 0 ? `${pad}${prefix}"` : `${pad}  `}${t}${i === parts.length - 1 ? `"${comma}` : ""}`,
          path,
          redacted: null,
        }),
      );
      return;
    }
    // Leaves: arrays print over several lines, all tagged with the array's path.
    const lines = (JSON.stringify(v, null, 2) ?? "null").split("\n");
    lines.forEach((l, i) => {
      const text = `${i === 0 ? pad + prefix : pad}${l}${i === lines.length - 1 ? comma : ""}`;
      out.push({ text, path, redacted: redaction(text, v) });
    });
  };
  walk(value, "", "", 0, "");
  return out;
}
