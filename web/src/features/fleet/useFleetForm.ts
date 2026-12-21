// One settings form for every instance of the selection (fleet form "A"): under All (a controller with All selected)
// the form shows the values of every answering instance (mixed where they differ) and saves only the changed fields
// to each of them; otherwise it is the form of the current instance (useInstance). The pure rules are in formModel.ts,
// the controls in FleetForm.tsx.
//
//   const ff = useFleetForm({ op: "get-uptime-settings", queryKey: qk.uptimeSettings, what: "Uptime settings",
//     toValues, write: (ref, v) => saveUptimeSettings(v, ref) });
//   <FleetScope form={ff} /> … <FfNumber field={ff.field("results_days")} label="Keep check results for" /> …
//   <FleetSaveBar form={ff} label="Save uptime settings" />
import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { createContext, useContext, useMemo, useState } from "react";
import { clientFor, unwrap, type Problem } from "../../api/client";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { useInstance, type InstanceRef } from "./context";
import {
  afterSave,
  changeCount,
  effective,
  emptyState,
  failureFieldErrors,
  isDirty,
  isMixed,
  nextValues,
  saveEach,
  setEdit,
  setOwn,
  staleInstances,
  undoEdit,
  type FormRow,
  type FormState,
  type Named,
  type SaveOutcome,
  type SaveTarget,
} from "./formModel";
import { ikey, invalidateFor } from "./instance";
import { onInstancesText } from "./notes";
import { livePath, useFleetInstances, useLiveFleet, useSelection, type ListInstance, type LiveOpId, type Tagged } from "./lists";

/** Inside OneInstanceSettings: the form must show this one instance even under All. */
const OneInstance = createContext(false);

export const OneInstanceProvider = OneInstance.Provider;

/** All selected on a controller and no single instance around (an InstanceProvider of another instance or OneInstanceSettings). */
export function useFleetAll(): boolean {
  const inst = useInstance();
  const one = useContext(OneInstance);
  const fleet = useFleetInstances();
  const sel = useSelection();
  return !one && inst === null && fleet.isController && sel.value === "all";
}

/** The current settings of an instance, asked now (not from a cache). */
export async function readLive<B>(op: LiveOpId, ref: InstanceRef, signal?: AbortSignal): Promise<B> {
  const get = clientFor(ref).GET as unknown as (path: string, init: object) => Promise<{ data?: unknown; error?: unknown; response: Response }>;
  return unwrap(await get(livePath(op), { signal })) as B;
}

export type WriteContext = {
  /** The instance ID ("local" for this instance). */
  id: string;
  /** Instances whose save failed before (this instance is saved first, see saveEach). */
  failed: ReadonlySet<string>;
};

export type FleetFormOptions<B, V> = {
  /** The live operation of the settings GET (also read right before each write). */
  op: LiveOpId;
  /** The settings key: invalidated on every saved instance. */
  queryKey: readonly unknown[];
  /** Name of the settings in toasts: "Uptime settings" → "Uptime settings saved". */
  what: string;
  toValues: (b: B) => V;
  /** Writes the merged values to one instance (its current settings plus the changed fields). */
  write: (ref: InstanceRef, next: V, current: B, ctx: WriteContext) => Promise<unknown>;
  /** Instance-specific fields (addresses, ports, paths, secrets): edited per instance under All. */
  own?: readonly (keyof V)[];
  /** Checks of a changed value; a message blocks the save. */
  validate?: { [K in keyof V]?: (v: V[K]) => string | undefined };
  enabled?: boolean;
  refetchInterval?: number;
  /** An answering instance that is not written (the reason, shown in the scope line). */
  skip?: (b: Tagged<B>) => string | undefined;
};

export type FieldBinding<T> = {
  key: string;
  /** The value shown: the edit, else the value every instance has; undefined while the values differ. */
  value: T | undefined;
  /** The values differ and the field is not changed. */
  mixed: boolean;
  /** The values of the instances differ (changed or not). */
  differs: boolean;
  changed: boolean;
  /** The typed text of a parsed field (numbers). */
  raw: string | undefined;
  /** The stored value of every instance now. */
  values: Named<T>[];
  /** The values of every instance before the first edit. */
  before: Named<T>[];
  set: (v: T, raw?: string) => void;
  undo: () => void;
  error: string | undefined;
  scope: FormScope;
};

export type OwnItem<T> = { id: string; ref: InstanceRef; name: string; value: T; before: T; changed: boolean; error: string | undefined; set: (v: T) => void; undo: () => void };

export type OwnBinding<T> = { key: string; items: OwnItem<T>[]; changed: boolean; undo: () => void; scope: FormScope };

export type FormScope = {
  /** This instance is a controller with instances (the scope line is shown). */
  fleet: boolean;
  /** Several instances are edited at once. */
  multi: boolean;
  /** The instances written on save. */
  targets: SaveTarget[];
  /** Instances of the selection that are not written, with the reason. */
  skipped: { name: string; reason: string }[];
  /** Number of instances of the selection (targets + skipped): names of all of them read "all instances". */
  total: number;
};

export type FleetForm<B, V> = {
  query: UseQueryResult<Tagged<B>[]>;
  instances: ListInstance[] | null;
  /** The answering, writable instances with their values. */
  rows: (FormRow<V> & { body: Tagged<B> })[];
  scope: FormScope;
  field: <K extends keyof V>(k: K) => FieldBinding<V[K]>;
  own: <K extends keyof V>(k: K) => OwnBinding<V[K]>;
  /** Whether some instance gets a value for which test is true (a field shown only while a switch is on). */
  some: <K extends keyof V>(k: K, test: (v: V[K]) => boolean) => boolean;
  /** The value an instance gets (its edit, the edit for all, else its own). */
  valueOn: <K extends keyof V>(id: string, k: K) => V[K] | undefined;
  /** Per instance: its stored settings and the values it gets on save (warnings before saving). */
  plan: () => { id: string; name: string; current: B; next: V }[];
  dirty: boolean;
  changes: number;
  valid: boolean;
  pending: boolean;
  /** The failed instances of the last save (their edits stay; retry saves them). */
  failures: SaveOutcome[];
  /** The problem of the last save on a single instance (field errors go to the fields). */
  problem: Problem | null;
  /** The field errors of the last save (several instances: prefixed with the instance's name). */
  serverErrors: Record<string, string>;
  /** Instances whose values changed elsewhere since the first edit. */
  stale: string[];
  save: () => Promise<boolean>;
  discard: () => void;
};

const pickOne = (b: unknown) => [b];

/** Errors an instance answers when the feature is off there. */
const offReasons: Record<string, string> = {
  apps_disabled: "apps are off",
  analytics_unavailable: "analytics are off",
  missing_scope: "missing rights",
  instance_missing_scope: "missing rights",
  forbidden: "missing rights",
};

/** Why an instance of the selection has no values in the form. */
function notReadable(i: ListInstance): string {
  if (i.state === "offline") return "offline";
  if (i.state === "pending") return "no answer yet";
  if (i.error) return offReasons[i.error] ?? `settings not readable (${i.error})`;
  return "settings not readable";
}

/** A fleet settings form; see the file comment. */
export function useFleetForm<B, V>(o: FleetFormOptions<B, V>): FleetForm<B, V> {
  const all = useFleetAll();
  const inst = useInstance();
  const fleet = useFleetInstances();
  const enabled = o.enabled !== false;
  const live = useLiveFleet<B>(o.op, {}, pickOne as (b: unknown) => B[], {
    key: o.queryKey,
    refetchInterval: o.refetchInterval ?? 60_000,
    enabled: enabled && all,
  });
  const singleQuery = useQuery({
    queryKey: ikey(inst, o.queryKey),
    queryFn: ({ signal }) => readLive<B>(o.op, inst, signal),
    enabled: enabled && !all,
    refetchInterval: o.refetchInterval,
    select: (b: B): Tagged<B>[] => [{ ...b, _instance: inst, _instanceName: fleet.nameOf(inst) }],
  });
  const query = all ? live.query : singleQuery;
  const instances = all ? live.instances : null;
  const [state, setState] = useState<FormState<V>>(emptyState<V>);
  const [failures, setFailures] = useState<SaveOutcome[]>([]);
  const [pending, setPending] = useState(false);
  const { toValues, skip } = o;

  const { rows, skipped } = useMemo(() => {
    const data = query.data ?? [];
    const out: (FormRow<V> & { body: Tagged<B> })[] = [];
    const left: { name: string; reason: string }[] = [];
    const states = new Map((instances ?? []).map((i) => [i.id, i]));
    for (const b of data) {
      const id = b._instance ?? "local";
      const st = states.get(id);
      const why = st?.state === "version_mismatch" ? "runs another npme version" : skip?.(b);
      if (why) {
        left.push({ name: b._instanceName, reason: why });
        continue;
      }
      out.push({ id, ref: b._instance, name: b._instanceName, values: toValues(b), body: b });
    }
    const answered = new Set(data.map((b) => b._instance ?? "local"));
    for (const i of instances ?? []) {
      if (answered.has(i.id)) continue;
      left.push({ name: i.name, reason: notReadable(i) });
    }
    return { rows: out, skipped: left };
  }, [query.data, instances, toValues, skip]);

  const targets: SaveTarget[] = rows.map((r) => ({ id: r.id, ref: r.ref, name: r.name }));
  const scope: FormScope = { fleet: fleet.isController, multi: all, targets, skipped, total: targets.length + skipped.length };
  const multi = rows.length > 1;
  const serverErrors = failureFieldErrors(failures, fieldErrors, multi, scope.total);
  const has = (obj: object, k: PropertyKey) => Object.prototype.hasOwnProperty.call(obj, k);

  const errorOf = (k: keyof V, v: unknown) => (o.validate?.[k] as ((x: unknown) => string | undefined) | undefined)?.(v);
  const editErrors: string[] = [];
  for (const k of Object.keys(state.edits) as (keyof V)[]) {
    const m = errorOf(k, state.edits[k]);
    if (m) editErrors.push(m);
  }
  for (const own of Object.values(state.own)) {
    for (const k of Object.keys(own) as (keyof V)[]) {
      const m = errorOf(k, own[k]);
      if (m) editErrors.push(m);
    }
  }

  const field = <K extends keyof V>(k: K): FieldBinding<V[K]> => {
    const changed = has(state.edits, k);
    const differs = rows.length > 1 && isMixed(rows, k);
    const value = changed ? (state.edits[k] as V[K]) : differs ? undefined : rows[0]?.values[k];
    return {
      key: String(k),
      value,
      mixed: differs && !changed,
      differs,
      changed,
      raw: state.raw[k],
      values: rows.map((r) => ({ id: r.id, name: r.name, value: r.values[k] })),
      before: rows.map((r) => ({ id: r.id, name: r.name, value: (state.base?.[r.id] ?? r.values)[k] })),
      set: (v, raw) => setState((s) => setEdit(s, rows, k, v, raw)),
      undo: () => setState((s) => undoEdit(s, k)),
      error: (changed ? errorOf(k, state.edits[k]) : undefined) ?? serverErrors[String(k)],
      scope,
    };
  };

  const own = <K extends keyof V>(k: K): OwnBinding<V[K]> => {
    const items = rows.map((r) => {
      const changed = has(state.own[r.id] ?? {}, k);
      const value = effective(r, state, k);
      return {
        id: r.id,
        ref: r.ref,
        name: r.name,
        value,
        before: (state.base?.[r.id] ?? r.values)[k],
        changed,
        error: changed ? errorOf(k, value) : undefined,
        set: (v: V[K]) => setState((s) => setOwn(s, rows, r.id, k, v)),
        // Back to its stored value removes the edit.
        undo: () => setState((s) => setOwn(s, rows, r.id, k, r.values[k])),
      };
    });
    return { key: String(k), items, changed: items.some((i) => i.changed), undo: () => setState((s) => undoEdit(s, k)), scope };
  };

  const save = async (): Promise<boolean> => {
    if (rows.length === 0 || editErrors.length > 0) return false;
    setPending(true);
    const at = state;
    try {
      const outcomes = await saveEach<V, B>(targets, at, {
        read: (t) => readLive<B>(o.op, t.ref),
        toValues: o.toValues,
        write: (t, next, current, failed) => o.write(t.ref, next, current, { id: t.id, failed }),
        toProblem,
      });
      await Promise.all(outcomes.filter((x) => x.ok).map((x) => invalidateFor(x.ref, o.queryKey)));
      const ok = outcomes.filter((x) => x.ok);
      const bad = outcomes.filter((x) => !x.ok);
      setFailures(bad);
      setState(afterSave(at, outcomes));
      if (bad.length === 0) {
        toast({ title: `${o.what} saved`, description: all && ok.length > 0 ? onInstancesText(ok.map((x) => x.name), scope.total) : undefined });
      } else if (ok.length > 0) {
        toast({
          title: `${o.what} saved on ${ok.length} of ${ok.length + bad.length} instances`,
          description: `Not saved on ${bad.map((x) => x.name).join(", ")}: see the form.`,
          tone: "warn",
        });
      }
      return bad.length === 0;
    } finally {
      setPending(false);
    }
  };

  return {
    query,
    instances,
    rows,
    scope,
    field,
    own,
    some: (k, test) => rows.some((r) => test(effective(r, state, k))),
    valueOn: (id, k) => {
      const r = rows.find((x) => x.id === id);
      return r ? effective(r, state, k) : undefined;
    },
    plan: () => rows.map((r) => ({ id: r.id, name: r.name, current: r.body as B, next: nextValues(r.values, state, r.id) })),
    dirty: isDirty(state),
    changes: changeCount(state),
    valid: editErrors.length === 0,
    pending,
    failures,
    problem: !all && failures.length === 1 ? (failures[0].problem ?? null) : null,
    serverErrors,
    stale: pending ? [] : staleInstances(rows, state).map((r) => r.name),
    save,
    discard: () => {
      setState(emptyState<V>());
      setFailures([]);
    },
  };
}
