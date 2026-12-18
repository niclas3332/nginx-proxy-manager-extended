export type Line = { t: string; stage: string; stream: string; text: string };

/** Appends next to prev and keeps the newest max lines. */
export function appendLines(prev: Line[], next: Line[], max: number): Line[] {
  const all = prev.length === 0 ? next : [...prev, ...next];
  return all.length > max ? all.slice(all.length - max) : all;
}

/** Seconds from the first line of each stage to the first line of the next stage (the last stage ends at its last line). */
export function stageDurations(
  lines: Line[],
): { stage: string; seconds: number }[] {
  const starts: { stage: string; at: number }[] = [];
  for (const l of lines) {
    const at = Date.parse(l.t);
    if (Number.isNaN(at)) continue;
    if (starts.length === 0 || starts[starts.length - 1].stage !== l.stage)
      starts.push({ stage: l.stage, at });
  }
  const end = Date.parse(lines[lines.length - 1]?.t ?? "");
  return starts.map((s, i) => {
    const to = i + 1 < starts.length ? starts[i + 1].at : end;
    return {
      stage: s.stage,
      seconds: Number.isNaN(to)
        ? 0
        : Math.max(0, Math.round((to - s.at) / 1000)),
    };
  });
}
