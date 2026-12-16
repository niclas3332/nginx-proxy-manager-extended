/** A new list with item first, followed by the newest entries of list, at most max entries in total. */
export function pushNewest<T>(list: T[], item: T, max: number): T[] {
  const out = [item, ...list];
  if (out.length > max) out.length = Math.max(max, 0);
  return out;
}
