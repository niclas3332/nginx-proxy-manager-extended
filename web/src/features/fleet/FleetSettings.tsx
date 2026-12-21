// Settings cards under All on a controller: the values of every instance (fleet grouping: a value equal everywhere
// once with "All instances", differing values with the instances that have them; "Show per instance" ungroups into
// one column per instance with its own Edit), "Edit" for one chosen instance (the card's own form in its InstanceProvider) and "Apply to all
// instances" for the values that are not instance-specific. Without All (one instance, no fleet) the card's own
// form, unchanged.
import { createContext, useContext, useState, type ReactNode } from "react";
import { clientFor, unwrap } from "../../api/client";
import { queryClient } from "../../api/queryClient";
import { FormField } from "../../components/FormField";
import { QueryState } from "../../components/QueryState";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogTrigger } from "../../components/ui/dialog";
import { Select } from "../../components/ui/select";
import { Skeleton } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { answeredInstances, groupByFleet, type InstanceInfo } from "./fleetGroup";
import { InstancesCell, PerInstanceToggle, useFleetGrouping } from "./FleetGrouping";
import { InstanceBanners } from "./InstanceBanners";
import { InstanceProvider, useInstance, type InstanceRef } from "./instance";
import { livePath, useFleetInstances, useLiveFleet, useSelection, type LiveOpId, type ListInstance, type Tagged } from "./lists";
import { applyFailure, applyTargets, type SettingField } from "./settingsOverview";

export type { SettingField } from "./settingsOverview";

/** Inside the edit panel of one instance: the card's form must not show the All view again. */
const OneInstance = createContext(false);

/**
 * A settings card's form of exactly one instance outside the Settings page (e.g. a dialog opened from a page that
 * needs the setting): never the All overview, requests go to instance.
 */
export function OneInstanceSettings({ instance, children }: { instance: InstanceRef; children: ReactNode }) {
  return (
    <OneInstance.Provider value={true}>
      <InstanceProvider value={instance}>{children}</InstanceProvider>
    </OneInstance.Provider>
  );
}

/** All selected on a controller and no single instance around (provider or edit panel): show every instance. */
export function useFleetAll(): boolean {
  const inst = useInstance();
  const one = useContext(OneInstance);
  const fleet = useFleetInstances();
  const sel = useSelection();
  return !one && inst === null && fleet.isController && sel.value === "all";
}

/** "Apply to all instances": put writes the shared values of source onto target (current values of that instance). */
export type ApplySpec<B> = {
  /** Right needed for the write, on all resources. */
  scope: string;
  put: (instance: InstanceRef, target: B, source: B) => Promise<unknown>;
  /** What the write would remove on target (a stricter privacy level, a shorter retention); shown before applying. */
  warn?: (target: B, source: B) => string[];
};

type Props<B> = {
  /** The live operation of the card's settings GET. */
  op: LiveOpId;
  /** The card's settings key: the overview lives under it, so a save that refreshes the key refreshes it too. */
  queryKey: readonly unknown[];
  /** "uptime settings" (banners, dialog). */
  what: string;
  fields: SettingField<B>[];
  apply?: ApplySpec<B>;
  enabled?: boolean;
  /** The card's form of one instance (uses useInstance). */
  children: ReactNode;
};

/** The card body: under All the overview of every instance, otherwise children. */
export function FleetSettings<B>(props: Props<B>) {
  const all = useFleetAll();
  if (!all) return <>{props.children}</>;
  return <AllInstances {...props} />;
}

const pickOne = (b: unknown) => [b];

/** The current settings of an instance, asked now (not from the controller's cache). */
async function readSettings<B>(op: LiveOpId, ref: InstanceRef): Promise<B> {
  const get = clientFor(ref).GET as unknown as (path: string, init: object) => Promise<{ data?: unknown; error?: unknown; response: Response }>;
  return unwrap(await get(livePath(op), {})) as B;
}

function AllInstances<B>({ op, queryKey, what, fields, apply, enabled = true, children }: Props<B>) {
  const can = useCan();
  const { query, instances } = useLiveFleet<B>(op, {}, pickOne as (b: unknown) => B[], { key: queryKey, refetchInterval: 60_000, enabled });
  const [editing, setEditing] = useState<string | undefined>(undefined);
  const items = query.data ?? [];
  const list = instances ?? [];
  const editRef = editing === undefined ? undefined : (list.find((i) => i.id === editing)?.ref ?? (editing === "local" ? null : editing));
  const editName = list.find((i) => i.id === editing)?.name ?? editing;
  // Instances with exactly the same values form one group; "Show per instance" ungroups the table.
  const grouping = useFleetGrouping(query.data, (x) => fields.map((f) => f.text(x)).join("\u0000"), instances);
  const of = answeredInstances(instances, "");
  const edit = (ref: InstanceRef) => setEditing(ref ?? "local");
  return (
    <div className="space-y-4">
      <InstanceBanners instances={instances} what={`the ${what}`} />
      <QueryState query={query} loading={<Skeleton className="h-24" />} isEmpty={() => false}>
        {() =>
          grouping.perInstance ? (
            <PerInstance fields={fields} items={items} onEdit={edit} canEdit={(ref) => editable(list, ref)} />
          ) : (
            <Overview fields={fields} items={items} of={of} total={grouping.total} />
          )
        }
      </QueryState>
      <div className="flex flex-wrap items-end gap-3">
        {!grouping.perInstance && (
          <FormField label="Edit the settings of" className="min-w-56">
            <Select
              value={editing}
              onValueChange={setEditing}
              placeholder="Choose an instance"
              options={list.map((i) => ({
                value: i.id,
                label: i.name,
                disabled: !editable(list, i.ref),
                description: i.ref === null ? "This instance" : i.state === "offline" ? "Offline" : i.state === "version_mismatch" ? "Another version: read-only" : undefined,
              }))}
            />
          </FormField>
        )}
        {apply && can(apply.scope, "*") && fields.some((f) => f.shared) && items.length > 1 && (
          <ApplyDialog op={op} queryKey={queryKey} what={what} fields={fields} apply={apply} items={items} instances={list} />
        )}
        <span className="pb-2">
          <PerInstanceToggle grouping={grouping} />
        </span>
      </div>
      {editing !== undefined && editRef !== undefined && (
        <section aria-label={`Settings of ${editName}`} className="space-y-4 border-t border-line pt-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-sm font-medium">
              Settings of <span className="font-semibold">{editName}</span>
            </p>
            <Button variant="ghost" size="sm" onClick={() => setEditing(undefined)}>
              Close
            </Button>
          </div>
          <OneInstance.Provider value={true}>
            <InstanceProvider value={editRef}>
              <div key={editing}>{children}</div>
            </InstanceProvider>
          </OneInstance.Provider>
        </section>
      )}
    </div>
  );
}

/** An instance whose form can open: not offline and answered (pending has no values yet). */
function editable(list: ListInstance[], ref: InstanceRef): boolean {
  const i = list.find((x) => x.ref === ref);
  return !i || (i.state !== "offline" && i.state !== "pending");
}

/**
 * Grouped: one line per setting; a value every instance has once with "All instances", otherwise each value with the
 * instances that have it (fleet grouping by the value text).
 */
function Overview<B>({ fields, items, of, total }: { fields: SettingField<B>[]; items: Tagged<B>[]; of: InstanceInfo[]; total: number }) {
  if (items.length === 0) return <p className="text-[13px] text-muted">No instance answered.</p>;
  return (
    <Table>
      <THead>
        <tr>
          <TH>Setting</TH>
          <TH>Value</TH>
        </tr>
      </THead>
      <TBody>
        {fields.map((f) => {
          const values = groupByFleet(items, f.text, of);
          return (
            <TR key={f.label}>
              <TD className="align-top text-[13px] font-medium">
                {f.label}
                {!f.shared && <span className="block text-xs font-normal text-muted">Per instance</span>}
              </TD>
              <TD className="text-[13px]">
                <ul className="space-y-1">
                  {values.map((v) => (
                    <li key={v.key} className="flex flex-wrap items-start gap-x-3 gap-y-0.5">
                      <span className="break-words">{f.text(v.row)}</span>
                      {total > 1 && <InstancesCell entry={v} total={total} />}
                    </li>
                  ))}
                </ul>
              </TD>
            </TR>
          );
        })}
      </TBody>
    </Table>
  );
}

/** Ungrouped: one column per instance with its own Edit; values that differ between instances are marked. */
function PerInstance<B>({
  fields,
  items,
  onEdit,
  canEdit,
}: {
  fields: SettingField<B>[];
  items: Tagged<B>[];
  onEdit: (ref: InstanceRef) => void;
  canEdit: (ref: InstanceRef) => boolean;
}) {
  return (
    <div className="overflow-x-auto">
      <Table>
        <THead>
          <tr>
            <TH>Setting</TH>
            {items.map((x) => (
              <TH key={x._instance ?? "local"}>
                <span className="flex flex-wrap items-center gap-2">
                  {x._instanceName}
                  <Button variant="secondary" size="sm" disabled={!canEdit(x._instance)} onClick={() => onEdit(x._instance)}>
                    Edit
                  </Button>
                </span>
              </TH>
            ))}
          </tr>
        </THead>
        <TBody>
          {fields.map((f) => {
            const texts = items.map((x) => f.text(x));
            const differs = texts.some((t) => t !== texts[0]);
            return (
              <TR key={f.label}>
                <TD className="align-top text-[13px] font-medium">
                  {f.label}
                  {differs && <span className="block text-xs font-normal text-warn">Differs</span>}
                </TD>
                {items.map((x, n) => (
                  <TD key={x._instance ?? "local"} className="align-top text-[13px] break-words">
                    {texts[n]}
                  </TD>
                ))}
              </TR>
            );
          })}
        </TBody>
      </Table>
    </div>
  );
}

type Result = { tone: BadgeTone; text: string };

function ApplyDialog<B>({
  op,
  queryKey,
  what,
  fields,
  apply,
  items,
  instances,
}: {
  op: LiveOpId;
  queryKey: readonly unknown[];
  what: string;
  fields: SettingField<B>[];
  apply: ApplySpec<B>;
  items: Tagged<B>[];
  instances: ListInstance[];
}) {
  const [open, setOpen] = useState(false);
  const [source, setSource] = useState("local");
  const [results, setResults] = useState<Record<string, Result> | null>(null);
  const [running, setRunning] = useState(false);
  const byId = new Map(items.map((x) => [x._instance ?? "local", x]));
  const src = byId.get(source);
  const targets = applyTargets(instances, new Set(byId.keys()), source);
  const shared = fields.filter((f) => f.shared);
  const kept = fields.filter((f) => !f.shared);
  const writable = targets.filter((t) => !t.skip);

  const run = async () => {
    setRunning(true);
    const out: Record<string, Result> = {};
    try {
      const from = await readSettings<B>(op, byId.get(source)?._instance ?? null);
      await Promise.all(
        targets.map(async (t) => {
          if (t.skip) {
            out[t.id] = { tone: "neutral", text: `Skipped: ${t.skip}` };
            return;
          }
          try {
            const current = await readSettings<B>(op, t.ref);
            await apply.put(t.ref, current, from);
            out[t.id] = { tone: "ok", text: "Applied" };
          } catch (e) {
            const f = applyFailure(toProblem(e));
            out[t.id] = f.skipped ? { tone: "neutral", text: `Skipped: ${f.text}` } : { tone: "danger", text: `Failed: ${f.text}` };
          }
        }),
      );
    } catch (e) {
      for (const t of targets) out[t.id] = { tone: "danger", text: `Failed: the source could not be read (${toProblem(e).detail ?? "error"})` };
    } finally {
      setResults(out);
      setRunning(false);
      await queryClient.invalidateQueries({ queryKey });
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) setResults(null);
      }}
    >
      <DialogTrigger asChild>
        <Button variant="secondary">Apply to all instances</Button>
      </DialogTrigger>
      <DialogContent
        wide
        title={`Apply the ${what} to all instances`}
        description="Copies the values below from one instance to every other instance. Values that belong to one instance (addresses, ports, paths, secrets) stay as they are."
      >
        <div className="space-y-4">
          <FormField label="Copy from">
            <Select
              value={source}
              onValueChange={(v) => {
                setSource(v);
                setResults(null);
              }}
              options={items.map((x) => ({ value: x._instance ?? "local", label: x._instanceName, description: x._instance === null ? "This instance" : undefined }))}
            />
          </FormField>
          {src && (
            <div>
              <p className="mb-1.5 text-sm font-medium">Copied values</p>
              <ul className="space-y-0.5 text-[13px]">
                {shared.map((f) => (
                  <li key={f.label}>
                    <span className="text-muted">{f.label}:</span> {f.text(src)}
                  </li>
                ))}
              </ul>
              {kept.length > 0 && <p className="mt-1.5 text-[13px] text-muted">Stay as they are on each instance: {kept.map((f) => f.label).join(", ")}.</p>}
            </div>
          )}
          <div>
            <p className="mb-1.5 text-sm font-medium">Instances</p>
            <ul className="space-y-1.5 text-[13px]">
              {targets.map((t) => {
                const r = results?.[t.id];
                const cur = byId.get(t.id);
                const warn = !r && !t.skip && src && cur && apply.warn ? apply.warn(cur, src) : [];
                return (
                  <li key={t.id}>
                    <span className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{t.name}</span>
                      {r ? (
                        <Badge tone={r.tone}>{r.text}</Badge>
                      ) : t.skip ? (
                        <Badge>Skipped: {t.skip}</Badge>
                      ) : (
                        <span className="text-muted">will be changed</span>
                      )}
                    </span>
                    {warn.length > 0 && (
                      <ul className="mt-0.5 list-disc pl-5 text-warn">
                        {warn.map((w) => (
                          <li key={w}>{w}</li>
                        ))}
                      </ul>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
          <DialogFooter>
            <DialogClose asChild>
              <Button variant="ghost">{results ? "Close" : "Cancel"}</Button>
            </DialogClose>
            {!results && (
              <Button pending={running} disabled={!src || writable.length === 0} onClick={() => void run()}>
                Apply to {writable.length} instance{writable.length === 1 ? "" : "s"}
              </Button>
            )}
          </DialogFooter>
        </div>
      </DialogContent>
    </Dialog>
  );
}
