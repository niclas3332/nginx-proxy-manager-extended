import { MinusCircle } from "lucide-react";
import { useMemo, type ReactNode } from "react";
import { Tooltip } from "../../../components/ui/tooltip";
import { cn } from "../../../lib/cn";
import { formatNumber } from "../../../lib/format";
import { useTop, type Dimension, type TopItem } from "../api";
import { useBlockState, type BlockIndex } from "../blockState";
import { fieldNames, rawOnlyCond, type CondField } from "../conds";
import { countryName } from "../isoNumeric";
import { deviceLabel, domainLabel, fineMs } from "../labels";
import { excludeValue, isValue, toggleIs, withFilter, withoutFilter, type AnalyticsState } from "../state";
import { AnalyticsCard } from "./AnalyticsCard";
import { AddressBadge, UABadge } from "./BlockBadges";

/** What a click on a row does. */
export type RowAction = {
  /** The field it filters (for the tooltip of disabled rows). */
  key: CondField | "bots" | "host";
  /** Needs single stored requests (raw-only filter). */
  rawOnly: boolean;
  /** The row is the active filter: a click removes it. */
  active: boolean;
  /** Tooltip of the row button; default "Show only this" / "Remove this filter". */
  hint?: string;
  apply: (s: AnalyticsState) => AnalyticsState;
  /** "Exclude this value": adds the value to an "is not" condition. */
  exclude?: (s: AnalyticsState) => AnalyticsState;
};

/** Click on a value: shows only it (an "is" condition), or removes that condition when it is the one shown. */
export function condAction(s: AnalyticsState, field: CondField, value: string): RowAction {
  const active = isValue(s, field) === value;
  return {
    key: field,
    rawOnly: rawOnlyCond({ field, op: "is", values: [value] }),
    active,
    apply: (st) => toggleIs(st, field, value),
    exclude: (st) => excludeValue(st, field, value),
  };
}

/** Click on a host (series of the chart): sets the host filter, or removes it. */
export function hostAction(s: AnalyticsState, value: string): RowAction {
  const active = s.filters.host === value;
  return { key: "host", rawOnly: false, active, apply: (st) => (active ? withoutFilter(st, "host") : withFilter(st, "host", value)) };
}

/** Name of the field of an action (tooltips). */
function actionName(key: RowAction["key"]): string {
  return key === "bots" ? "bots" : key === "host" ? "host" : fieldNames[key];
}

// Heuristic: a bot top-list key is the browser name the user-agent parser gave the bot ("Googlebot", "curl"), or the
// user agent itself (cut to 512 characters) when the parser found no name, or "(no user agent)". The API does not say
// which, so a key without "/", "(", ")" or ";" and at most 64 characters counts as a name. A real user agent without
// those characters would set a browser filter that matches nothing; the user can remove that chip.
function looksLikeBrowserName(key: string): boolean {
  return key !== "(no user agent)" && key.length <= 64 && !/[/();]/.test(key);
}

function botAction(s: AnalyticsState, key: string): RowAction {
  const browser = looksLikeBrowserName(key);
  const active = s.bots === "only" && (!browser || isValue(s, "browser") === key);
  return {
    key: "bots",
    rawOnly: browser,
    active,
    hint: active
      ? "Remove this filter"
      : browser
        ? `Show only bot requests from “${key}” (bots only + browser filter)`
        : "Show only bot requests (this is a user agent, not a bot name, so it cannot be filtered by itself)",
    apply: (st) => {
      if (active) return { ...(browser ? toggleIs(st, "browser", key) : st), bots: "include" };
      const next = { ...st, bots: "only" as const };
      return browser ? toggleIs(next, "browser", key) : next;
    },
  };
}

type Spec = {
  title: string;
  description: string;
  empty: string;
  action: (s: AnalyticsState, item: TopItem, source: string) => RowAction | null;
  label?: (item: TopItem) => ReactNode;
  /** Block-state badge of a row (addresses, user agents). */
  badge?: (item: TopItem, blocks: BlockIndex) => ReactNode;
  mono?: boolean;
  /** Slowest paths: the bar and the main number are the average response time. */
  byTime?: boolean;
};

export const topSpecs: Partial<Record<Dimension, Spec>> = {
  domains: {
    title: "Domains",
    description: "Requested domains.",
    empty: "No requests in this range.",
    action: (s, i) => condAction(s, "domain", i.key),
    label: (i) => (i.key === "_" ? <span className="text-muted italic">{domainLabel(i.key)}</span> : i.key),
    mono: true,
  },
  paths: {
    title: "Pages",
    description: "Requested paths, without the query string.",
    empty: "No requests in this range.",
    action: (s, i) => condAction(s, "path", i.key),
    mono: true,
  },
  referrers: {
    title: "Referrers",
    description: "Websites that linked to yours.",
    empty: "No request came with a referrer from another site.",
    action: (s, i) => condAction(s, "referrer_domain", i.key),
    mono: true,
  },
  browsers: {
    title: "Browsers",
    description: "From the user agent.",
    empty: "No browsers recognized in this range.",
    action: (s, i) => condAction(s, "browser", i.key),
  },
  os: {
    title: "Operating systems",
    description: "From the user agent.",
    empty: "No operating systems recognized in this range.",
    action: (s, i) => condAction(s, "os", i.key),
  },
  devices: {
    title: "Devices",
    description: "Desktop, mobile, tablet, bot or other.",
    empty: "No requests in this range.",
    action: (s, i) => condAction(s, "device", i.key),
    label: (i) => deviceLabel(i.key),
  },
  status: {
    title: "Status codes",
    description: "HTTP answers; codes from single requests, classes (2xx) from daily data.",
    empty: "No requests in this range.",
    action: (s, i, source) => {
      if (source === "raw") return condAction(s, "status", i.key);
      const m = /^([1-5])xx$/.exec(i.key);
      return m ? condAction(s, "status_class", m[1]) : null;
    },
    mono: true,
  },
  slowest_paths: {
    title: "Slowest pages",
    description: "Paths by average response time.",
    empty: "No requests in this range.",
    action: (s, i) => condAction(s, "path", i.key),
    mono: true,
    byTime: true,
  },
  ips: {
    title: "IP addresses",
    description: "Shortened addresses show as a network range (CIDR).",
    empty: "No stored IP addresses in this range (the privacy level may store none).",
    action: (s, i) => condAction(s, "ip", i.key),
    badge: (i, b) => <AddressBadge ip={i.key} info={b.ip({ ip: i.key })} />,
    mono: true,
  },
  asns: {
    title: "Networks",
    description: "Autonomous systems (internet providers, hosting companies).",
    empty: "No networks recognized in this range (needs a GeoIP database).",
    action: (s, i) => condAction(s, "asn", i.key),
    label: (i) => (
      <>
        {i.label !== i.key && i.label ? i.label : `AS${i.key}`}
        {i.label !== i.key && i.label && <span className="ml-1.5 font-mono text-xs text-muted">AS{i.key}</span>}
      </>
    ),
  },
  bots: {
    title: "Bots",
    description: "Crawlers and scripts, by name or user agent.",
    empty: "No bot requests in this range.",
    action: (s, i) => botAction(s, i.key),
    badge: (i, b) => (looksLikeBrowserName(i.key) ? null : <UABadge match={b.ua({ user_agent: i.key })} />),
  },
};

export const countrySpec: Spec = {
  title: "Countries",
  description: "",
  empty: "No requests with a known country in this range.",
  action: (s, i) => condAction(s, "country", i.key),
  label: (i) => (
    <>
      {countryName(i.key)}
      <span className="ml-1.5 font-mono text-xs text-muted">{i.key}</span>
    </>
  ),
};

/**
 * Rows of a top list: each row is a button that adds (or removes) its filter, with a share bar relative to the top
 * row. Raw-only filters are disabled with an explanation when the range is older than the raw retention.
 */
export function TopRows({
  spec,
  items,
  source,
  state,
  onChange,
  rawBlocked,
  blocks,
}: {
  spec: Spec;
  items: TopItem[];
  source: string;
  state: AnalyticsState;
  onChange: (next: AnalyticsState) => void;
  rawBlocked: string | null;
  blocks?: BlockIndex;
}) {
  const value = (i: TopItem) => (spec.byTime ? (i.avg_response_ms ?? 0) : i.requests);
  const max = Math.max(...items.map(value), 1);
  const showVisitors = !spec.byTime && items.some((i) => i.visitors !== null);
  return (
    <div>
      <p className="-mx-2 flex justify-end px-2 pb-1 text-[11px] text-muted" aria-hidden>
        {spec.byTime ? (
          <>
            <span className="w-16 text-right">Requests</span>
            <span className="w-16 text-right">Avg. time</span>
          </>
        ) : (
          <>
            {showVisitors && <span className="w-16 text-right">Visitors</span>}
            <span className="w-16 text-right">Requests</span>
          </>
        )}
      </p>
    <ul className="-mx-2 space-y-px">
      {items.map((i) => {
        const action = spec.action(state, i, source);
        const blocked = action?.rawOnly && rawBlocked ? rawBlocked.replace("{filter}", actionName(action.key)) : null;
        const text = typeof spec.label === "function" ? spec.label(i) : i.key;
        const badge = blocks && spec.badge ? spec.badge(i, blocks) : null;
        const content = (
          <>
            <span className="flex items-baseline justify-between gap-3 text-sm">
              <span className="flex min-w-0 items-center gap-1.5">
                <span className={cn("min-w-0 truncate", spec.mono && "font-mono text-[13px]")} title={i.key}>
                  {text}
                </span>
                {badge}
              </span>
              <span className="flex shrink-0 items-baseline tabular-nums">
                {spec.byTime ? (
                  <>
                    <span className="w-16 text-right text-xs text-muted">{formatNumber(i.requests)}</span>
                    <span className="w-16 text-right">{i.avg_response_ms !== null ? fineMs(i.avg_response_ms) : "—"}</span>
                  </>
                ) : (
                  <>
                    {showVisitors && <span className="w-16 text-right text-xs text-muted">{i.visitors !== null ? formatNumber(i.visitors) : "—"}</span>}
                    <span className="w-16 text-right">{formatNumber(i.requests)}</span>
                  </>
                )}
              </span>
            </span>
            <span className="mt-1 block h-1 rounded-full bg-accent-soft" aria-hidden>
              <span className={cn("block h-full rounded-full", action?.active ? "bg-ink" : "bg-accent")} style={{ width: `${(value(i) / max) * 100}%` }} />
            </span>
          </>
        );
        const cls = cn("block w-full rounded-md px-2 py-1.5 text-left", action?.active && "bg-accent-soft/70");
        if (!action) {
          return (
            <li key={i.key} className={cls}>
              {content}
            </li>
          );
        }
        if (blocked) {
          return (
            <li key={i.key}>
              <Tooltip content={blocked}>
                <button type="button" aria-disabled className={cn(cls, "cursor-not-allowed text-muted [&_.bg-accent]:bg-muted/50")} onClick={(e) => e.preventDefault()}>
                  {content}
                </button>
              </Tooltip>
            </li>
          );
        }
        const exclude = action.exclude;
        return (
          <li key={i.key} className="group flex items-stretch">
            <button
              type="button"
              aria-pressed={action.active}
              title={action.hint ?? (action.active ? "Remove this filter" : "Show only this")}
              className={cn(cls, "min-w-0 flex-1 hover:bg-raised")}
              onClick={() => onChange(action.apply(state))}
            >
              {content}
            </button>
            {exclude && (
              <button
                type="button"
                title={`Exclude this value (${i.key})`}
                aria-label="Exclude this value"
                className="grid w-6 shrink-0 place-items-center rounded-md text-muted opacity-0 group-hover:opacity-100 hover:bg-raised hover:text-ink focus-visible:opacity-100"
                onClick={() => onChange(exclude(state))}
              >
                <MinusCircle className="size-3.5" aria-hidden />
              </button>
            )}
          </li>
        );
      })}
    </ul>
    </div>
  );
}

/** One top-list card (domains, pages, referrers, …) of the analytics page. */
export function TopTable({
  dimension,
  state,
  now,
  onChange,
  rawBlocked,
}: {
  dimension: Dimension;
  state: AnalyticsState;
  now: number;
  onChange: (next: AnalyticsState) => void;
  /** Tooltip for raw-only rows when the range is older than the raw retention ({filter} = filter name); null = allowed. */
  rawBlocked: (source: string) => string | null;
}) {
  const spec = topSpecs[dimension]!;
  const query = useTop(state, now, dimension);
  const source = query.data?.source ?? "raw";
  // Block state of the shown addresses (IP table) or user agents (bots without a name); one call per table.
  const items = query.data?.items;
  const lookupRows = useMemo(
    () => (dimension === "ips" ? (items ?? []).map((i) => ({ ip: i.key })) : dimension === "bots" ? (items ?? []).filter((i) => !looksLikeBrowserName(i.key)).map((i) => ({ user_agent: i.key })) : []),
    [dimension, items],
  );
  const blocks = useBlockState(lookupRows);
  return (
    <AnalyticsCard
      title={spec.title}
      description={spec.description}
      source={query.data?.source}
      query={query}
      isEmpty={(d) => (d.items ?? []).length === 0}
      empty={spec.empty}
    >
      {(d) => <TopRows spec={spec} items={d.items ?? []} source={source} state={state} onChange={onChange} rawBlocked={rawBlocked(source)} blocks={blocks} />}
    </AnalyticsCard>
  );
}
