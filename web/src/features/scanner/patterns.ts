// Pattern syntax of the scanner blocker, the same rules as scanner.ValidatePattern on the server.

/** Spaces, control characters and the replacement character (invalid UTF-8 on the server). */
const badChar = /[\s\p{Cc}�]/u;

/**
 * Why a pattern is invalid, or null: lowercase, starts with / or *, * only as the first and/or last character,
 * 2 to 200 characters, no spaces or control characters. /a matches exactly, /a* by prefix, *a by suffix, *a* anywhere.
 */
export function patternError(p: string): string | null {
  const n = [...p].length;
  if (n < 2 || n > 200) return "must be 2 to 200 characters long";
  if (p[0] !== "/" && p[0] !== "*") return "must start with / or *";
  if (p !== p.toLowerCase()) return "must be lowercase";
  if (badChar.test(p)) return "must not contain spaces or control characters";
  let body = p.startsWith("*") ? p.slice(1) : p;
  if (body.endsWith("*")) body = body.slice(0, -1);
  if (body.includes("*")) return "* is only allowed as the first or last character";
  if (body === "") return "must contain at least one character besides *";
  return null;
}

/** One pattern per line; blank lines skipped, lowercased; errors carry the 1-based line number. */
export function parsePatternLines(text: string): { patterns: string[]; errors: { line: number; message: string }[] } {
  const patterns: string[] = [];
  const errors: { line: number; message: string }[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const p = raw.trim().toLowerCase();
    if (p === "") return;
    const message = patternError(p);
    if (message) errors.push({ line: i + 1, message });
    else patterns.push(p);
  });
  return { patterns, errors };
}
