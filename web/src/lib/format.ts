// The UI is English; numbers and dates use one fixed locale so every page reads the same.
const locale = "en-GB";
const num = new Intl.NumberFormat(locale);
const num1 = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 });
const pct = new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 1 });
const dateTime = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" });
const relative = new Intl.RelativeTimeFormat(locale, { numeric: "auto" });
const timeOfDay = new Intl.DateTimeFormat(locale, { hour: "2-digit", minute: "2-digit", second: "2-digit" });

const byteUnits = ["B", "KB", "MB", "GB", "TB", "PB"];

/** 1536 → "1.5 KB" (1 KB = 1024 B). */
export function formatBytes(n: number): string {
  let v = n;
  let i = 0;
  while (Math.abs(v) >= 1024 && i < byteUnits.length - 1) {
    v /= 1024;
    i++;
  }
  return `${i === 0 ? num.format(v) : num1.format(v)} ${byteUnits[i]}`;
}

/** 12345 → "12,345". */
export function formatNumber(n: number): string {
  return num.format(n);
}

/** 0.123 → "12.3%". */
export function formatPercent(ratio: number): string {
  return pct.format(ratio);
}

/** 85 → "85 ms", 1234 → "1.2 s". */
export function formatMs(ms: number): string {
  return ms < 1000 ? `${num.format(Math.round(ms))} ms` : `${num1.format(ms / 1000)} s`;
}

function toDate(v: string | number): Date {
  return new Date(v);
}

/** ISO string or unix ms → "16 Dec 2026, 17:05" (local time). */
export function formatDateTime(v: string | number): string {
  const d = toDate(v);
  return Number.isNaN(d.getTime()) ? "–" : dateTime.format(d);
}

/** ISO string or unix ms → "17:05:09" (local time). */
export function formatTimeOfDay(v: string | number): string {
  const d = toDate(v);
  return Number.isNaN(d.getTime()) ? "–" : timeOfDay.format(d);
}

const steps: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 365 * 24 * 3600],
  ["month", 30 * 24 * 3600],
  ["week", 7 * 24 * 3600],
  ["day", 24 * 3600],
  ["hour", 3600],
  ["minute", 60],
  ["second", 1],
];

/** ISO string or unix ms → "3 hours ago", "in 10 days". */
export function formatRelative(v: string | number, now: number = Date.now()): string {
  const t = toDate(v).getTime();
  if (Number.isNaN(t)) return "–";
  const secs = (t - now) / 1000;
  for (const [unit, size] of steps) {
    if (Math.abs(secs) >= size || unit === "second") {
      return relative.format(Math.round(secs / size), unit);
    }
  }
  return "–";
}

/** Change from prev to cur in percent (150 vs 100 → 50); null when prev is 0. */
export function deltaPercent(cur: number, prev: number): number | null {
  if (prev === 0) return null;
  return ((cur - prev) / prev) * 100;
}
