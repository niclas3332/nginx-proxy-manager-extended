/** A new list with item first, followed by the newest entries of list, at most max entries in total. */
export function pushNewest<T>(list: T[], item: T, max: number): T[] {
  return pushNewestMany(list, [item], max);
}

/**
 * Like pushNewest for a batch (oldest first, as it arrived): takes only the newest max items of the batch, then merges
 * them in front of list once.
 */
export function pushNewestMany<T>(list: T[], items: T[], max: number): T[] {
  if (max <= 0) return [];
  const n = max;
  const newest = items.slice(-n).reverse();
  const out = newest.concat(list.slice(0, Math.max(n - newest.length, 0)));
  return out;
}
