// Messages of failed dynamic imports: Chrome, Safari, Firefox, and Vite's CSS preload helper.
const chunkErrorPatterns = [
  /failed to fetch dynamically imported module/i,
  /importing a module script failed/i,
  /error loading dynamically imported module/i,
  /unable to preload css/i,
];

/**
 * Reports whether e comes from loading a code chunk that no longer exists, typically after an image upgrade while
 * the tab was open. The fix for the user is a page reload.
 */
export function isChunkLoadError(e: unknown): boolean {
  if (!(e instanceof Error)) return false;
  if (e.name === "ChunkLoadError") return true;
  return chunkErrorPatterns.some((p) => p.test(e.message));
}
