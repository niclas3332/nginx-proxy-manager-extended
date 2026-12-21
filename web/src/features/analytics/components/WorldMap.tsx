import { useQuery } from "@tanstack/react-query";
import { geoEqualEarth, geoPath } from "d3-geo";
import type { Feature, FeatureCollection, Geometry } from "geojson";
import { useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import atlasUrl from "world-atlas/countries-110m.json?url";
import { qk } from "../../../api/keys";
import { Skeleton } from "../../../components/ui/skeleton";
import { formatNumber } from "../../../lib/format";
import type { TopItem } from "../api";
import { countryName, ISO_ALPHA2 } from "../isoNumeric";
import { condAction } from "./TopTable";
import { isValue, type AnalyticsState } from "../state";

type Country = { code: string | undefined; name: string; d: string; cx: number; cy: number };
type Shapes = { width: number; height: number; countries: Country[] };

const WIDTH = 960;

// world-atlas has no ISO id for Kosovo (XK, user-assigned code); N. Cyprus and Somaliland have no ISO code at all.
const byName: Record<string, string> = { Kosovo: "XK" };

async function loadShapes(): Promise<Shapes> {
  const res = await fetch(atlasUrl);
  if (!res.ok) throw new Error(`Could not load the map (HTTP ${res.status}).`);
  const topo = (await res.json()) as Topology<{ countries: GeometryCollection<{ name: string }> }>;
  const all = feature(topo, topo.objects.countries) as FeatureCollection<Geometry, { name: string }>;
  // Antarctica takes a fifth of the height and gets no traffic worth a map.
  const land: FeatureCollection<Geometry, { name: string }> = { type: "FeatureCollection", features: all.features.filter((f) => f.id !== "010") };
  const projection = geoEqualEarth().fitWidth(WIDTH, land);
  const path = geoPath(projection);
  const [, [, maxY]] = path.bounds(land);
  const countries = land.features.map((f: Feature<Geometry, { name: string }>) => {
    const [cx, cy] = path.centroid(f);
    return {
      code: (f.id !== undefined ? ISO_ALPHA2[String(f.id)] : undefined) ?? byName[f.properties.name],
      name: f.properties.name,
      d: path(f) ?? "",
      cx,
      cy,
    };
  });
  return { width: WIDTH, height: Math.ceil(maxY), countries };
}

// Sequential scale: one hue (the accent) from light to strong, 5 steps on a log scale (traffic is very uneven).
const steps = [28, 46, 64, 82, 100];
const stepFill = (i: number) => `color-mix(in oklab, var(--color-accent) ${steps[i]}%, var(--color-surface))`;

function step(v: number, max: number): number {
  if (max <= 1) return steps.length - 1;
  return Math.min(steps.length - 1, Math.floor((Math.log1p(v) / Math.log1p(max)) * steps.length));
}

type Hover = { name: string; requests: number; x: number; y: number };

/**
 * World map of the requests per country (Equal Earth projection). Hover or focus shows the numbers; a click on a
 * country with requests filters by it (again: removes the filter).
 */
export function WorldMap({
  items,
  state,
  onChange,
  unit = { one: "request", many: "requests" },
}: {
  items: TopItem[];
  state: AnalyticsState;
  onChange: (next: AnalyticsState) => void;
  /** What the numbers count (tooltip, labels, legend); default requests. */
  unit?: { one: string; many: string };
}) {
  const word = (n: number) => (n === 1 ? unit.one : unit.many);
  const shapes = useQuery({ queryKey: qk.worldAtlas, queryFn: loadShapes, staleTime: Infinity, gcTime: Infinity });
  const box = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState<Hover | null>(null);
  const counts = useMemo(() => new Map(items.map((i) => [i.key, i.requests])), [items]);
  const max = Math.max(0, ...counts.values());

  if (shapes.isPending) return <Skeleton className="aspect-[2.1] w-full" />;
  if (shapes.isError) return <p className="py-6 text-center text-[13px] text-muted">The map could not be loaded. The country list has the same numbers.</p>;
  const { width, height, countries } = shapes.data;

  const show = (c: Country, x: number, y: number) => setHover({ name: c.code ? countryName(c.code) : c.name, requests: (c.code && counts.get(c.code)) || 0, x, y });
  const pick = (code: string) => onChange(condAction(state, "country", code).apply(state));

  function onPointer(c: Country, e: PointerEvent<SVGPathElement>) {
    const r = box.current?.getBoundingClientRect();
    if (r) show(c, e.clientX - r.left, e.clientY - r.top);
  }
  function onFocus(c: Country) {
    const r = box.current?.getBoundingClientRect();
    if (r) show(c, (c.cx / width) * r.width, (c.cy / height) * r.height);
  }
  function onKey(code: string, e: KeyboardEvent) {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      pick(code);
    }
  }

  return (
    <div>
      <div ref={box} className="relative">
        <svg viewBox={`0 0 ${width} ${height}`} className="block h-auto w-full" role="group" aria-label={`${unit.many[0].toUpperCase()}${unit.many.slice(1)} per country on a world map`}>
          {countries.map((c, idx) => {
            const n = c.code ? (counts.get(c.code) ?? 0) : 0;
            const active = !!c.code && isValue(state, "country") === c.code;
            const clickable = !!c.code && (n > 0 || active);
            return (
              <path
                key={c.code ?? `x${idx}`}
                d={c.d}
                fill={n > 0 ? stepFill(step(n, max)) : "var(--color-raised)"}
                stroke={active ? "var(--color-ink)" : "var(--color-surface)"}
                strokeWidth={active ? 1.5 : 0.5}
                className={clickable ? "cursor-pointer outline-none hover:brightness-90 focus-visible:brightness-90 dark:hover:brightness-125" : undefined}
                tabIndex={clickable ? 0 : undefined}
                role={clickable ? "button" : undefined}
                aria-pressed={clickable ? active : undefined}
                aria-label={clickable ? `${countryName(c.code!)}: ${formatNumber(n)} ${word(n)}` : undefined}
                onPointerMove={(e) => onPointer(c, e)}
                onPointerLeave={() => setHover(null)}
                onFocus={() => onFocus(c)}
                onBlur={() => setHover(null)}
                onClick={clickable ? () => pick(c.code!) : undefined}
                onKeyDown={clickable ? (e) => onKey(c.code!, e) : undefined}
              />
            );
          })}
        </svg>
        {hover && (
          <div
            className="pointer-events-none absolute z-10 -translate-x-1/2 -translate-y-full rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs whitespace-nowrap shadow-md"
            style={{ left: hover.x, top: hover.y - 10 }}
          >
            <p className="font-medium tabular-nums">
              {formatNumber(hover.requests)} {word(hover.requests)}
            </p>
            <p className="text-muted">{hover.name}</p>
          </div>
        )}
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted" aria-hidden>
        <span className="flex items-center gap-1">
          <span className="size-2.5 rounded-sm bg-raised" />
          none
        </span>
        <span className="flex items-center gap-1">
          1
          {steps.map((_, i) => (
            <span key={i} className="h-2.5 w-4 first:rounded-l-sm last:rounded-r-sm" style={{ background: stepFill(i) }} />
          ))}
          {formatNumber(max)} {word(max)}
        </span>
      </div>
    </div>
  );
}
