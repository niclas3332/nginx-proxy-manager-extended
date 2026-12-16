const base = "http://npme.invalid";

/**
 * Returns the in-app path from a ?next= value, or "/" when the value could lead to another origin. Allowed: paths
 * that start with one "/" ("/hosts?q=1"). Rejected: null, relative paths, "//host", "/\host", absolute URLs and
 * values with control characters (browsers drop tabs and newlines, so "/\t/host" would become "//host").
 */
export function safeNext(v: string | null): string {
  if (!v || !v.startsWith("/") || v.startsWith("//") || v.startsWith("/\\")) return "/";
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\\]/.test(v)) return "/";
  try {
    if (new URL(v, base).origin !== base) return "/";
  } catch {
    return "/";
  }
  return v;
}
