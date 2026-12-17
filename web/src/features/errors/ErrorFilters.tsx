import { X } from "lucide-react";
import { useId, useState } from "react";
import { Input } from "../../components/ui/input";
import { Select, type SelectOption } from "../../components/ui/select";
import { cn } from "../../lib/cn";
import { DEFAULT_SERVER } from "../analytics/labels";
import { ERROR_RANGES, parseStatus, type ErrorCause, type ErrorFilters as Filters, type ErrorRange, type ErrorSource } from "./model";

const rangeNames: Record<ErrorRange, string> = { "1h": "Last hour", "24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days" };

const ALL = "all";

const sourceOptions: SelectOption[] = [
  { value: ALL, label: "All sources" },
  { value: "request", label: "Requests (5xx)" },
  { value: "stream", label: "Streams" },
  { value: "system", label: "System" },
];

/** Name of the host key "_": the default server, and system errors that belong to no host. */
export const NO_HOST = `${DEFAULT_SERVER} or no host`;

/** Host ID → name; "_" is the default server; the ID itself for a host that is not in the list. */
export function hostLabel(id: string, names: Map<string, string> | null): string {
  if (id === "_") return NO_HOST;
  return names?.get(id) ?? id;
}

/** Status code field: applies a full code (100..599) as soon as it is typed, and an empty field removes the filter. */
function StatusInput({ value, onChange }: { value: number | undefined; onChange: (v: number | undefined) => void }) {
  const [text, setText] = useState(value === undefined ? "" : String(value));
  // The filter changed elsewhere (Back, a group link, a removed filter): show it, unless the field already does.
  const [shown, setShown] = useState(value);
  if (shown !== value) {
    setShown(value);
    if (parseStatus(text) !== value) setText(value === undefined ? "" : String(value));
  }
  const id = useId();
  const invalid = text !== "" && parseStatus(text) === undefined;
  return (
    <div className="flex items-center gap-2">
      <label htmlFor={id} className="text-[13px] text-muted">
        Status
      </label>
      <Input
        id={id}
        inputMode="numeric"
        maxLength={3}
        placeholder="5xx"
        value={text}
        aria-invalid={invalid || undefined}
        title={invalid ? "Enter a status code from 100 to 599." : undefined}
        onChange={(e) => {
          const t = e.target.value.trim();
          setText(t);
          if (t === "") onChange(undefined);
          else {
            const n = parseStatus(t);
            if (n !== undefined) onChange(n);
          }
        }}
        className="h-8 w-20 font-mono text-[13px]"
      />
    </div>
  );
}

/**
 * Filter bar of the Errors page: range, host, cause, status and source. Domain and path (set by opening a group)
 * show as removable chips. onlyHost: the Incidents tab, where only the host applies.
 */
export function ErrorFilters({
  filters,
  onChange,
  hostNames,
  causes,
  onlyHost = false,
}: {
  filters: Filters;
  onChange: (next: Filters) => void;
  hostNames: Map<string, string> | null;
  causes: ErrorCause[] | undefined;
  onlyHost?: boolean;
}) {
  const ids = useId();
  const set = <K extends keyof Filters>(k: K, v: Filters[K] | undefined) => {
    const next = { ...filters };
    if (v === undefined) delete next[k];
    else next[k] = v;
    onChange(next);
  };

  const hostOptions: SelectOption[] = [{ value: ALL, label: "All hosts" }];
  const known = [...(hostNames ?? new Map<string, string>())].sort((a, b) => a[1].localeCompare(b[1]));
  for (const [id, name] of known) hostOptions.push({ value: id, label: name });
  if (!onlyHost) hostOptions.push({ value: "_", label: NO_HOST });
  if (filters.host && !hostOptions.some((o) => o.value === filters.host)) hostOptions.push({ value: filters.host, label: hostLabel(filters.host, hostNames) });

  const causeOptions: SelectOption[] = [{ value: ALL, label: "All causes" }, ...(causes ?? []).map((c) => ({ value: c.code, label: c.name }))];
  if (filters.cause && !causeOptions.some((o) => o.value === filters.cause)) causeOptions.push({ value: filters.cause, label: filters.cause });

  const chip = "inline-flex max-w-full items-center gap-1 rounded-full border border-line bg-surface py-0.5 pr-1 pl-2.5 text-[13px]";
  const remove = "grid size-5 shrink-0 place-items-center rounded-full text-muted hover:bg-raised hover:text-ink";
  const chips = onlyHost ? [] : (["domain", "path"] as const).filter((k) => filters[k]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-3">
        {!onlyHost && (
          <div role="group" aria-label="Time range" className="inline-flex rounded-lg border border-line bg-surface p-0.5">
            {ERROR_RANGES.map((r) => (
              <button
                key={r}
                type="button"
                aria-pressed={filters.range === r}
                title={rangeNames[r]}
                onClick={() => onChange({ ...filters, range: r })}
                className={cn(
                  "h-7 rounded-md px-2.5 text-[13px] font-medium text-muted tabular-nums transition-colors hover:text-ink",
                  filters.range === r && "bg-raised text-ink",
                )}
              >
                {r}
              </button>
            ))}
          </div>
        )}
        <div className="flex items-center gap-2">
          <span id={`${ids}-host`} className="text-[13px] text-muted">
            Host
          </span>
          <Select
            aria-labelledby={`${ids}-host`}
            value={filters.host ?? ALL}
            onValueChange={(v) => set("host", v === ALL ? undefined : v)}
            options={hostOptions}
            className="h-8 w-52"
          />
        </div>
        {!onlyHost && (
          <>
            {causes && (
              <div className="flex items-center gap-2">
                <span id={`${ids}-cause`} className="text-[13px] text-muted">
                  Cause
                </span>
                <Select
                  aria-labelledby={`${ids}-cause`}
                  value={filters.cause ?? ALL}
                  onValueChange={(v) => set("cause", v === ALL ? undefined : v)}
                  options={causeOptions}
                  className="h-8 w-56"
                />
              </div>
            )}
            <StatusInput value={filters.status} onChange={(v) => set("status", v)} />
            <div className="flex items-center gap-2">
              <span id={`${ids}-source`} className="text-[13px] text-muted">
                Source
              </span>
              <Select
                aria-labelledby={`${ids}-source`}
                value={filters.source ?? ALL}
                onValueChange={(v) => set("source", v === ALL ? undefined : (v as ErrorSource))}
                options={sourceOptions}
                className="h-8 w-40"
              />
            </div>
          </>
        )}
      </div>
      {chips.length > 0 && (
        <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Active filters">
          {chips.map((k) => {
            const name = k === "domain" ? "Domain" : "Path";
            const value = filters[k]!;
            return (
              <span key={k} className={chip}>
                <span className="text-muted">{name}</span>
                <span className="min-w-0 truncate font-mono text-[12.5px] font-medium" title={value}>
                  {value}
                </span>
                <button type="button" className={remove} aria-label={`Remove filter ${name} ${value}`} onClick={() => set(k, undefined)}>
                  <X className="size-3.5" aria-hidden />
                </button>
              </span>
            );
          })}
        </div>
      )}
    </div>
  );
}
