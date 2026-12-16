import type { UseQueryResult } from "@tanstack/react-query";
import { ChevronRight, RotateCw, ShieldAlert } from "lucide-react";
import { RadioGroup } from "radix-ui";
import { useId } from "react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Skeleton } from "../../components/ui/skeleton";
import { cn } from "../../lib/cn";
import { can, type Grant } from "../../lib/grants";
import { toProblem } from "../../lib/problem";
import type { Host } from "../hosts/api";
import { hostScopes, isPlanned, plainDescription, type ScopeInfo } from "./api";

/** What sensitive scopes are; shown in Custom mode above them and in Preset mode when the preset has any. */
export function SensitiveNote() {
  return (
    <div className="flex gap-2.5 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5 text-[13px]">
      <ShieldAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
      <p>
        <span className="font-medium">Sensitive scopes.</span> They allow deleting, raw nginx snippets, tokens or settings. A token with{" "}
        <span className="font-mono">hosts:snippets</span> is as powerful as your own login. Pick them only when the program really needs them.
      </p>
    </div>
  );
}

/** What the user picked for one scope: everything, or only some hosts (host IDs). */
export type ScopeChoice = { mode: "all" | "hosts"; hosts: string[] };
/** Picked scopes; a scope that is not a key is not granted. */
export type GrantChoices = Record<string, ScopeChoice>;

/** The grants a set of choices stands for: kind "*" for "all", one host grant per picked host otherwise. */
export function choicesToGrants(choices: GrantChoices): Grant[] {
  return Object.entries(choices).flatMap(([scope, c]) =>
    c.mode === "all" ? [{ scope, kind: "*", id: "*" }] : c.hosts.map((id) => ({ scope, kind: "host", id })),
  );
}

/** First reason the choices cannot be sent, or null. */
export function choicesProblem(choices: GrantChoices): string | null {
  const entries = Object.entries(choices);
  if (entries.length === 0) return "Pick at least one scope.";
  const empty = entries.find(([, c]) => c.mode === "hosts" && c.hosts.length === 0);
  return empty ? `Pick at least one host for ${empty[0]}, or choose "All hosts".` : null;
}

function HostPicker({
  scope,
  hosts: query,
  picked,
  own,
  onChange,
}: {
  scope: string;
  hosts: UseQueryResult<Host[]>;
  picked: string[];
  own: Grant[];
  onChange: (ids: string[]) => void;
}) {
  if (query.isPending) {
    return (
      <div className="space-y-1.5" role="status" aria-label="Loading hosts">
        <Skeleton className="h-7" />
        <Skeleton className="h-7" />
      </div>
    );
  }
  if (query.isError) {
    return (
      <div className="space-y-2 text-[13px]">
        <p className="text-danger">Could not load the hosts: {toProblem(query.error).detail}</p>
        <Button variant="secondary" size="sm" onClick={() => query.refetch()} pending={query.isFetching}>
          <RotateCw aria-hidden />
          Try again
        </Button>
      </div>
    );
  }
  const hosts = query.data;
  if (hosts.length === 0) {
    return <p className="text-[13px] text-muted">There are no hosts to pick (or you may not see them). Choose “All hosts” instead.</p>;
  }
  return (
    <ul className="max-h-48 divide-y divide-line overflow-y-auto rounded-md border border-line bg-canvas" aria-label={`Hosts for ${scope}`}>
      {[...hosts]
        .sort((a, b) => a.name.localeCompare(b.name))
        .map((h) => {
          const id = `${scope}-host-${h.id}`;
          const allowed = can(own, scope, "host", h.id);
          return (
            <li key={h.id} className="flex items-center gap-2.5 px-2.5 py-1.5">
              <Checkbox
                id={id}
                checked={picked.includes(h.id)}
                disabled={!allowed}
                onCheckedChange={(c) => onChange(c === true ? [...picked, h.id] : picked.filter((x) => x !== h.id))}
              />
              <label htmlFor={id} className={cn("min-w-0 flex-1 text-[13px]", !allowed && "opacity-50")}>
                <span className="font-medium">{h.name}</span>
                {h.domains && h.domains.length > 0 && <span className="ml-2 font-mono text-[12px] text-muted">{h.domains[0]}</span>}
              </label>
            </li>
          );
        })}
    </ul>
  );
}

const modeItem =
  "inline-flex h-7 items-center rounded-md px-2.5 text-[13px] font-medium text-muted hover:text-ink " +
  "data-[state=checked]:bg-surface data-[state=checked]:text-ink data-[state=checked]:shadow-sm disabled:opacity-50";

function ScopeRow({
  info,
  choice,
  own,
  hosts,
  onChange,
}: {
  info: ScopeInfo;
  choice: ScopeChoice | undefined;
  own: Grant[];
  hosts: UseQueryResult<Host[]>;
  onChange: (c: ScopeChoice | undefined) => void;
}) {
  const id = useId();
  const perHost = hostScopes.has(info.scope);
  // A session has every scope; a token can only pass on what it has itself.
  // "All" sends kind "*", which only an own kind "*" grant covers.
  const canAll = can(own, info.scope, "*");
  const canSome = canAll || (perHost && own.some((g) => g.scope === info.scope && g.kind === "host"));
  return (
    <li className={cn("px-3 py-2.5", choice && "bg-accent-soft/40")}>
      <div className="flex items-start gap-3">
        <Checkbox
          id={id}
          className="mt-0.5"
          checked={choice !== undefined}
          disabled={!canSome}
          onCheckedChange={(c) => onChange(c === true ? { mode: canAll ? "all" : "hosts", hosts: [] } : undefined)}
        />
        <label htmlFor={id} className={cn("min-w-0 flex-1", !canSome && "opacity-50")}>
          <span className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[13px] font-medium">{info.scope}</span>
            {info.sensitive && (
              <Badge tone="warn">
                <ShieldAlert className="size-3" aria-hidden />
                Sensitive
              </Badge>
            )}
          </span>
          <span className="mt-0.5 block text-[13px] text-muted">{plainDescription(info)}</span>
          {!canSome && <span className="mt-0.5 block text-xs text-muted">Your own login does not have this scope.</span>}
        </label>
      </div>
      {choice && perHost && (
        <div className="mt-2.5 ml-7 space-y-2">
          <RadioGroup.Root
            value={choice.mode}
            onValueChange={(m) => onChange({ ...choice, mode: m as ScopeChoice["mode"] })}
            aria-label={`Hosts for ${info.scope}`}
            className="inline-flex rounded-lg bg-raised p-0.5"
          >
            <RadioGroup.Item value="all" disabled={!canAll} className={modeItem}>
              All hosts
            </RadioGroup.Item>
            <RadioGroup.Item value="hosts" className={modeItem}>
              Only these hosts
            </RadioGroup.Item>
          </RadioGroup.Root>
          {choice.mode === "hosts" && (
            <>
              <HostPicker scope={info.scope} hosts={hosts} picked={choice.hosts} own={own} onChange={(ids) => onChange({ ...choice, hosts: ids })} />
              {info.scope === "hosts:write" && (
                <p className="text-xs text-muted">Creating hosts and changing access lists or networks needs “All hosts”.</p>
              )}
            </>
          )}
        </div>
      )}
    </li>
  );
}

function ScopeList({ list, ...rest }: { list: ScopeInfo[] } & Omit<Parameters<typeof GrantEditor>[0], "scopes">) {
  return (
    <ul className="divide-y divide-line overflow-hidden rounded-lg border border-line bg-surface">
      {list.map((s) => (
        <ScopeRow
          key={s.scope}
          info={s}
          choice={rest.value[s.scope]}
          own={rest.own}
          hosts={rest.hosts}
          onChange={(c) => {
            const next = { ...rest.value };
            if (c) next[s.scope] = c;
            else delete next[s.scope];
            rest.onChange(next);
          }}
        />
      ))}
    </ul>
  );
}

/**
 * Pick scopes one by one. Each scope that the API checks per host can be limited to some hosts.
 * Groups: everyday scopes, sensitive scopes (with a warning) and planned scopes (collapsed, nothing uses them yet).
 * <GrantEditor scopes={scopes} value={choices} onChange={setChoices} own={me.grants} hosts={useHosts()} />
 */
export function GrantEditor(props: {
  scopes: ScopeInfo[];
  value: GrantChoices;
  onChange: (v: GrantChoices) => void;
  own: Grant[];
  hosts: UseQueryResult<Host[]>;
}) {
  const { scopes, ...rest } = props;
  const active = scopes.filter((s) => !isPlanned(s));
  const normal = active.filter((s) => !s.sensitive);
  const sensitive = active.filter((s) => s.sensitive);
  const planned = scopes.filter(isPlanned);
  const plannedPicked = planned.filter((s) => rest.value[s.scope]).length;
  return (
    <div className="space-y-5">
      <ScopeList list={normal} {...rest} />
      {sensitive.length > 0 && (
        <section className="space-y-2">
          <SensitiveNote />
          <ScopeList list={sensitive} {...rest} />
        </section>
      )}
      {planned.length > 0 && (
        <details className="group rounded-lg border border-line">
          <summary className="flex cursor-pointer list-none items-center gap-2 rounded-lg px-3 py-2.5 text-sm font-medium hover:bg-raised/50 [&::-webkit-details-marker]:hidden">
            <ChevronRight className="size-4 text-muted transition-transform group-open:rotate-90" aria-hidden />
            Planned ({planned.length})
            <span className="font-normal text-muted">nothing in npme uses these yet</span>
            {plannedPicked > 0 && <Badge tone="accent">{plannedPicked} picked</Badge>}
          </summary>
          <div className="border-t border-line p-2">
            <ScopeList list={planned} {...rest} />
          </div>
        </details>
      )}
    </div>
  );
}
