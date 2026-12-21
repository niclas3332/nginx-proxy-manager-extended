import { ArrowDown, ArrowUp, CloudOff, Trash2, X } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { Controller, useFieldArray, useForm, useWatch, type UseFormReturn } from "react-hook-form";
import type { Problem } from "../../api/client";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Skeleton } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { Textarea } from "../../components/ui/textarea";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { formatDateTime } from "../../lib/format";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useHosts, type Host } from "../hosts/api";
import { NewHostDialog } from "../hosts/HostDialog";
import { useCan } from "../auth/useMe";
import { useInstance, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, useMergedList, type ListInstance, type Tagged } from "../fleet/lists";
import { RunsOnBody } from "../fleet/listUtil";
import { monitorsQuery, saveStatusPage, useDeleteStatusPage, useStatusPage, useStatusPages, type PublicPage, type StatusPage, type StatusPageInput } from "./api";
import { entryInstance, entryMonitorInstance, formatDuration, formatUptime, isPaused, remoteEntryNote, type Monitor } from "./model";

/**
 * One monitor of the page. instance and the names are empty for a monitor of the page's own instance; a remote entry
 * names its instance relative to the page (an instance ID, or controller) or, before the fleet controller resolved
 * it, by names only.
 */
type Entry = { monitorId: string; label: string; instance: string; instanceName: string; monitorName: string };

type StoredEntry = NonNullable<StatusPage["monitors"]>[number];

type Values = {
  name: string;
  /** "" = draft. */
  hostId: string;
  title: string;
  description: string;
  historyDays: "30" | "60" | "90";
  hidePaused: boolean;
  monitors: Entry[];
};

const draft = "draft";
const maxMonitors = 50;

const historyOptions = [
  { value: "30", label: "30 days" },
  { value: "60", label: "60 days" },
  { value: "90", label: "90 days" },
];

const toValues = (p?: StatusPage): Values => ({
  name: p?.name ?? "",
  hostId: p?.host_id ?? "",
  title: p?.title ?? "",
  description: p?.description ?? "",
  historyDays: String(p?.history_days ?? 90) as Values["historyDays"],
  hidePaused: p?.hide_paused ?? false,
  monitors: (p?.monitors ?? []).map((m) => ({
    monitorId: m.monitor_id,
    label: m.label,
    instance: m.instance ?? "",
    instanceName: m.instance_name ?? "",
    monitorName: m.monitor_name ?? "",
  })),
});

const isRemote = (e: Entry) => e.instance !== "" || e.instanceName !== "";

/** Body of one entry: a local entry by its ID; a remote one with every identity field it has. */
function entryBody(e: Entry): NonNullable<StatusPageInput["monitors"]>[number] {
  const label = e.label.trim();
  if (!isRemote(e)) return { monitor_id: e.monitorId, label };
  return {
    ...(e.instance && { instance: e.instance }),
    ...(e.instanceName && { instance_name: e.instanceName }),
    ...(e.monitorId && { monitor_id: e.monitorId }),
    ...(e.monitorName && { monitor_name: e.monitorName }),
    label,
  };
}

const toBody = (v: Values): StatusPageInput => ({
  name: v.name.trim(),
  host_id: v.hostId,
  title: v.title.trim(),
  description: v.description,
  history_days: Number(v.historyDays) as StatusPageInput["history_days"],
  hide_paused: v.hidePaused,
  monitors: v.monitors.map(entryBody),
});

type Placed = { fields: Partial<Record<"name" | "hostId" | "title" | "description" | "historyDays" | "monitors", string>>; alert: Problem | null };

const apiFields: Record<string, keyof Placed["fields"]> = {
  name: "name",
  host_id: "hostId",
  title: "title",
  description: "description",
  history_days: "historyDays",
};

/** Field errors of a problem at the inputs; "monitors.2.label" goes to the monitor list and names the row. */
function placeErrors(p: Problem, v: Values, names: Map<string, string>): Placed {
  if (p.code === "name_taken") return { fields: { name: [p.detail, p.hint].filter(Boolean).join(" ") }, alert: null };
  const fields: Placed["fields"] = {};
  let other = false;
  for (const [k, msg] of Object.entries(fieldErrors(p))) {
    const m = /^monitors(?:\.(\d+)(?:\.\w+)?)?$/.exec(k);
    if (apiFields[k]) fields[apiFields[k]] ??= msg;
    else if (m) {
      const row = m[1] !== undefined ? v.monitors[Number(m[1])] : undefined;
      fields.monitors ??= row ? `${row.label || names.get(row.monitorId) || row.monitorName || row.monitorId}: ${msg}` : msg;
    } else other = true;
  }
  const placed = Object.keys(fields).length > 0;
  if (placed && !other) return { fields, alert: { status: p.status, code: p.code, detail: "Fix the fields marked in red, then save again." } };
  // A host that already has a page answers 409 conflict without a field.
  if (p.code === "conflict") return { fields: { ...fields, hostId: [p.detail, p.hint].filter(Boolean).join(" ") }, alert: null };
  return { fields, alert: p };
}

const required = (what: string) => (v: string) => v.trim() !== "" || `Enter ${what}.`;
const max = (n: number) => (v: string) => [...v].length <= n || `Use at most ${n} characters.`;

/** Key of a monitor over all instances (refs as on the controller). */
const monitorKey = (ref: InstanceRef, id: string) => `${ref ?? "local"}:${id}`;

/** The stored copy of an entry (fetched_at, error of the fleet controller), matched by its IDs or its names. */
function storedEntry(stored: StoredEntry[], e: Entry): StoredEntry | undefined {
  return stored.find(
    (s) =>
      (e.instance !== "" && e.monitorId !== "" && s.instance === e.instance && s.monitor_id === e.monitorId) ||
      (e.instanceName !== "" && e.monitorName !== "" && s.instance_name === e.instanceName && s.monitor_name === e.monitorName),
  );
}

const instanceStateNote: Partial<Record<ListInstance["state"], string>> = {
  offline: " (offline)",
  version_mismatch: " (other npme version)",
};

/**
 * Monitors in display order with their public labels; up/down buttons change the order. On a fleet controller the
 * picker lists the monitors of every instance, grouped by instance; a monitor of another instance than the page's
 * becomes a remote entry that the fleet controller feeds.
 */
function MonitorPicker({
  form,
  monitors,
  instances,
  stored,
  error,
}: {
  form: UseFormReturn<Values>;
  /** Monitors of every instance (on a controller), else of this instance. */
  monitors: Tagged<Monitor>[] | undefined;
  /** State of every instance of the merged list; null outside a controller. */
  instances: ListInstance[] | null;
  /** Entries of the saved page, for the state of remote entries. */
  stored: StoredEntry[];
  error: string | undefined;
}) {
  const addId = useId();
  const inst = useInstance();
  const fleet = useFleetInstances();
  const [showPaused, setShowPaused] = useState(false);
  const { fields, append, remove, move } = useFieldArray({
    control: form.control,
    name: "monitors",
    rules: { validate: (v) => v.length > 0 || "Add at least one monitor." },
  });
  const byKey = useMemo(() => new Map((monitors ?? []).map((m) => [monitorKey(m._instance, m.id), m])), [monitors]);
  const states = useMemo(() => new Map((instances ?? []).map((i) => [i.ref ?? "local", i.state])), [instances]);
  /** The instance holding an entry's monitor; undefined = not in the lists here (names only, or no controller). */
  const refOf = (e: Entry): InstanceRef | undefined => {
    if (!isRemote(e)) return inst;
    if (!fleet.isController || e.instance === "") return undefined;
    return entryMonitorInstance(inst, e.instance);
  };
  const chosen = new Set(
    fields.flatMap((f) => {
      const ref = refOf(f);
      return ref === undefined ? [] : [monitorKey(ref, f.monitorId)];
    }),
  );
  const own = (m: Tagged<Monitor>) => m._instance === inst;
  const groupOf = (m: Tagged<Monitor>) => `${m._instanceName}${instanceStateNote[states.get(m._instance ?? "local") ?? "online"] ?? ""}`;
  // Paused monitors are offered only on request; chosen ones stay in the list above, marked paused. The page's own
  // instance comes first.
  const options = (monitors ?? [])
    .filter((m) => !chosen.has(monitorKey(m._instance, m.id)) && (showPaused || !isPaused(m)))
    .sort((a, b) => Number(own(b)) - Number(own(a)) || a._instanceName.localeCompare(b._instanceName) || a.name.localeCompare(b.name))
    .map((m) => ({
      value: monitorKey(m._instance, m.id),
      label: isPaused(m) ? `${m.name} (paused)` : m.name,
      group: fleet.isController ? groupOf(m) : undefined,
    }));
  const add = (key: string) => {
    const m = byKey.get(key);
    if (!m) return;
    const instance = entryInstance(inst, m._instance);
    append(
      instance === undefined
        ? { monitorId: m.id, label: m.name, instance: "", instanceName: "", monitorName: "" }
        : { monitorId: m.id, label: m.name, instance, instanceName: m._instanceName, monitorName: m.name },
    );
  };
  return (
    <fieldset className="min-w-0" aria-describedby={`${addId}-help`}>
      <legend className="mb-1.5 text-sm font-medium">
        Monitors
        <span className="ml-0.5 text-muted" aria-hidden>
          *
        </span>
      </legend>
      {fields.length > 0 && (
        <ol className="mb-2 divide-y divide-line rounded-lg border border-line">
          {fields.map((f, i) => {
            const ref = refOf(f);
            const m = ref === undefined ? undefined : byKey.get(monitorKey(ref, f.monitorId));
            const remote = isRemote(f);
            const name = m?.name ?? (f.monitorName || f.monitorId);
            // The instance name: the entry's own for remote entries (kept up to date by the fleet controller).
            const instName = remote ? f.instanceName || (ref !== undefined ? fleet.nameOf(ref) : f.instance) : fleet.nameOf(inst);
            const note = remote ? remoteEntryNote(storedEntry(stored, f) ?? {}, instName) : null;
            const where = fleet.isController || remote ? ` on ${instName}` : "";
            return (
              <li key={f.id} className="flex items-center gap-2 px-2.5 py-2">
                <span className="w-5 shrink-0 text-right text-xs text-muted tabular-nums">{i + 1}</span>
                <div className="min-w-0 flex-1">
                  <Input
                    aria-label={`Label of ${name}`}
                    placeholder={name}
                    maxLength={100}
                    className="h-8"
                    {...form.register(`monitors.${i}.label`, { validate: max(100) })}
                  />
                  <p className="mt-0.5 truncate text-xs text-muted">
                    {m || remote ? `Monitor: ${name}${where}${m && isPaused(m) ? " · paused" : ""}` : "Monitor not found"}
                  </p>
                  {note && (
                    <p className={cn("mt-0.5 flex items-start gap-1 text-xs break-words", note.problem ? "text-warn" : "text-muted")}>
                      {note.problem && <CloudOff className="mt-px size-3.5 shrink-0" aria-hidden />}
                      <span className="min-w-0">{note.text}</span>
                    </p>
                  )}
                </div>
                <Button variant="ghost" size="icon" className="size-8" aria-label={`Move ${name} up`} disabled={i === 0} onClick={() => move(i, i - 1)}>
                  <ArrowUp aria-hidden />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  className="size-8"
                  aria-label={`Move ${name} down`}
                  disabled={i === fields.length - 1}
                  onClick={() => move(i, i + 1)}
                >
                  <ArrowDown aria-hidden />
                </Button>
                <Button variant="ghost" size="icon" className="size-8" aria-label={`Remove ${name}`} onClick={() => remove(i)}>
                  <X aria-hidden />
                </Button>
              </li>
            );
          })}
        </ol>
      )}
      {fields.length < maxMonitors && (
        <>
          <span id={addId} className="sr-only">
            Add a monitor
          </span>
          {/* Remounted after each pick, so it shows the placeholder again. */}
          <Select
            key={fields.length}
            value={undefined}
            onValueChange={add}
            options={options}
            placeholder={options.length === 0 ? (showPaused ? "No more monitors" : "No more active monitors") : "Add a monitor…"}
            disabled={options.length === 0}
            aria-labelledby={addId}
            aria-invalid={error ? true : undefined}
          />
          <div className="mt-2 flex items-center gap-2">
            <Checkbox id={`${addId}-paused`} checked={showPaused} onCheckedChange={(c) => setShowPaused(c === true)} />
            <label htmlFor={`${addId}-paused`} className="text-[13px]">
              Show paused monitors
            </label>
          </div>
        </>
      )}
      {error && <p className="mt-1.5 text-[13px] text-danger">{error}</p>}
      <p id={`${addId}-help`} className="mt-1.5 text-[13px] text-muted">
        Visitors see only the label, the state and the uptime, never targets, instances or errors. 1 to 50 monitors.
        {fleet.isController && " The fleet controller fetches the data of monitors on other instances every minute."}
      </p>
    </fieldset>
  );
}

function HidePausedRow({ checked, onChange }: { checked: boolean; onChange: (v: boolean) => void }) {
  const id = useId();
  return (
    <div className="flex items-start gap-3">
      <Switch id={id} checked={checked} onCheckedChange={onChange} aria-describedby={`${id}-help`} className="mt-0.5" />
      <div className="min-w-0">
        <label htmlFor={id} className="text-sm font-medium">
          Hide paused monitors
        </label>
        <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
          Visitors do not see monitors while they are paused (also by a disabled host), nor their incidents.
        </p>
      </div>
    </div>
  );
}

const overallText: Record<PublicPage["overall"], string> = {
  operational: "All services are operational",
  degraded: "Degraded: some services are down",
  down: "All services are down",
};
const overallClass: Record<PublicPage["overall"], string> = {
  operational: "bg-ok-soft text-ok",
  degraded: "bg-warn-soft text-warn",
  down: "bg-danger-soft text-danger",
};
const stateText: Record<string, string> = { up: "Operational", down: "Down", unknown: "Unknown", paused: "Paused" };

/** What visitors of the saved page see now, as text (the public page itself may show it up to 60 s later). */
function Preview({ id }: { id: string }) {
  const page = useStatusPage(id);
  return (
    <section aria-label="Preview" className="rounded-lg border border-line bg-canvas p-3.5">
      <h3 className="mb-2 text-[13px] font-medium text-muted">Preview of the saved page</h3>
      <QueryState query={page} loading={<Skeleton className="h-24" />}>
        {({ public: p }) => (
          <div className="space-y-3 text-sm">
            <div>
              <p className="font-semibold break-words">{p.title}</p>
              {p.description && <p className="mt-0.5 text-[13px] whitespace-pre-line text-muted break-words">{p.description}</p>}
            </div>
            <p className={cn("rounded-md px-3 py-2 font-medium", overallClass[p.overall])} role="status">
              {overallText[p.overall]}
            </p>
            <ul className="divide-y divide-line rounded-md border border-line bg-surface">
              {(p.monitors ?? []).map((m, i) => (
                <li key={i} className="px-3 py-2">
                  <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                    <span className="min-w-0 font-medium break-words">{m.label}</span>
                    <span className={cn("text-[13px] font-medium", m.state === "up" ? "text-ok" : m.state === "down" ? "text-danger" : "text-muted")}>
                      {stateText[m.state] ?? m.state}
                    </span>
                  </div>
                  <div className="mt-1.5 flex h-4 gap-px" aria-hidden>
                    {(m.days ?? []).map((d) => (
                      <span
                        key={d.date}
                        title={d.uptime === null ? `${d.date}: no data` : `${d.date}: ${formatUptime(d.uptime)} uptime`}
                        className={cn("min-w-px flex-1 rounded-[1px]", d.uptime === null ? "bg-line" : d.uptime < 100 ? "bg-danger" : "bg-ok")}
                      />
                    ))}
                  </div>
                  <p className="mt-1 text-xs text-muted">
                    {m.uptime === null ? "No data" : `${formatUptime(m.uptime)} uptime`} in {p.history_days} days
                  </p>
                </li>
              ))}
            </ul>
            <div>
              <p className="text-[13px] font-medium">Incidents in the last 14 days</p>
              {(p.incidents ?? []).length === 0 ? (
                <p className="text-[13px] text-muted">No incidents.</p>
              ) : (
                <ul className="mt-1 space-y-1 text-[13px]">
                  {(p.incidents ?? []).map((inc, i) => (
                    <li key={i} className="flex flex-wrap justify-between gap-x-3">
                      <span className="font-medium break-words">{inc.label}</span>
                      <span className="text-muted">
                        {formatDateTime(inc.started_at)},{" "}
                        {inc.ended_at
                          ? formatDuration((Date.parse(inc.ended_at) - Date.parse(inc.started_at)) / 1000)
                          : "ongoing"}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <p className="text-xs text-muted">Visitors see saved changes within a minute.</p>
          </div>
        )}
      </QueryState>
    </section>
  );
}

function StatusPageForm({
  page,
  allPages,
  allHosts,
  readOnlyInstance,
  presetHost,
  onDone,
}: {
  page?: StatusPage;
  allPages: Tagged<StatusPage>[];
  allHosts: Tagged<Host>[] | null;
  /** The instance is offline or runs another version. */
  readOnlyInstance: boolean;
  /** A new page for this status host (opened from the host form). */
  presetHost?: string;
  onDone: () => void;
}) {
  const id = page?.id;
  const inst = useInstance();
  const can = useCan();
  const readOnly = readOnlyInstance || !can("uptime:write", "*");
  const canDelete = !readOnlyInstance && can("uptime:delete", "*");
  // Only the pages and hosts of the instance the form works on.
  const pages = useMemo(() => allPages.filter((p) => p._instance === inst), [allPages, inst]);
  const hosts = useMemo(() => (allHosts ? allHosts.filter((h) => h._instance === inst) : null), [allHosts, inst]);
  const form = useForm<Values>({ defaultValues: page ? toValues(page) : { ...toValues(), hostId: presetHost ?? "" } });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const [addingHost, setAddingHost] = useState(false);
  const guard = useStaleGuard(form, page?.updated_at, () => toValues(page), pending);
  // The monitors of every instance (not only the selected one): a page can list monitors of other instances.
  const { query: monitors, instances } = useMergedList({
    op: "list-uptime-monitors",
    local: monitorsQuery,
    pick: (b) => (b as { monitors?: Monitor[] | null }).monitors ?? [],
    selection: "all",
  });
  const del = useDeleteStatusPage();
  const hostId = useWatch({ control: form.control, name: "hostId" });
  const names = useMemo(() => new Map((monitors.data ?? []).map((m) => [m.id, m.name])), [monitors.data]);
  const placed = useMemo(() => (problem ? placeErrors(problem, form.getValues(), names) : null), [problem, form, names]);
  const err = (name: keyof Placed["fields"]) => form.formState.errors[name]?.message ?? placed?.fields[name];

  const hostOptions = useMemo(() => {
    const usedBy = new Map(pages.filter((p) => p.id !== id && p.host_id).map((p) => [p.host_id, p.name]));
    const opts = [
      { value: draft, label: "Draft (not published)" },
      ...(hosts ?? [])
        .filter((h) => h.kind === "status")
        .map((h) => {
          const other = usedBy.get(h.id);
          return {
            value: h.id,
            label: `${h.name}${h.domains?.[0] ? ` (${h.domains[0]})` : ""}`,
            description: other ? `Already shows "${other}"` : undefined,
            disabled: other !== undefined,
          };
        }),
    ];
    if (hostId && !opts.some((o) => o.value === hostId)) opts.push({ value: hostId, label: "Host not visible", description: undefined, disabled: false });
    return opts;
  }, [hosts, pages, id, hostId]);

  const save = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const saved = await saveStatusPage(toBody(v), id, inst);
      form.reset(toValues(saved));
      toast({ title: id ? "Status page saved" : "Status page created", description: saved.name });
      onDone();
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  return (
    <form noValidate onSubmit={save} className="space-y-5">
      {guard.stale && <StaleNote what="status page" onReload={guard.reload} />}
      <fieldset disabled={readOnly} className="min-w-0 space-y-5">
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Name" required help="Only shown here, for example “Public status”." error={err("name")}>
            <Input autoFocus={!readOnly} placeholder="Public status" {...form.register("name", { validate: { required: required("a name"), max: max(100) } })} />
          </FormField>
          <Controller
            control={form.control}
            name="hostId"
            render={({ field }) => (
              <div>
                <FormField
                  label="Host"
                  error={err("hostId")}
                  help={
                    <>
                      A host of kind status page serves it under its domain.{" "}
                      {can("hosts:write", "host", "*") && (
                        <button type="button" onClick={() => setAddingHost(true)} className="text-accent hover:underline">
                          Create a status host
                        </button>
                      )}
                    </>
                  }
                >
                  <Select value={field.value || draft} onValueChange={(v) => field.onChange(v === draft ? "" : v)} options={hostOptions} />
                </FormField>
                {/* Created on the page's instance and chosen at once; the form keeps everything typed so far. */}
                <NewHostDialog open={addingHost} onOpenChange={setAddingHost} kind="status" onCreated={(h) => field.onChange(h.id)} />
              </div>
            )}
          />
        </div>
        <FormField label="Title" required help="Heading of the public page." error={err("title")}>
          <Input placeholder="Example status" {...form.register("title", { validate: { required: required("a title"), max: max(100) } })} />
        </FormField>
        <FormField label="Description" help="Plain text under the title, up to 1000 characters. Line breaks are kept; HTML and Markdown are shown as typed." error={err("description")}>
          <Textarea rows={3} {...form.register("description", { validate: max(1000) })} />
        </FormField>
        <Controller
          control={form.control}
          name="historyDays"
          render={({ field }) => (
            <FormField label="History" help="Days of uptime bars on the page." error={err("historyDays")} className="sm:max-w-56">
              <Select value={field.value} onValueChange={field.onChange} options={historyOptions} />
            </FormField>
          )}
        />
        <Controller
          control={form.control}
          name="hidePaused"
          render={({ field }) => <HidePausedRow checked={field.value} onChange={field.onChange} />}
        />
        <MonitorPicker
          form={form}
          monitors={monitors.data}
          instances={instances}
          stored={page?.monitors ?? []}
          error={form.formState.errors.monitors?.root?.message ?? form.formState.errors.monitors?.message ?? err("monitors")}
        />
      </fieldset>
      {id && <Preview id={id} />}
      <ProblemAlert problem={placed?.alert ?? null} fields={[]} />
      <DialogFooter>
        {id && canDelete && (
          <ConfirmDialog
            trigger={
              <Button variant="ghost" className="text-danger sm:mr-auto">
                <Trash2 aria-hidden />
                Delete
              </Button>
            }
            title={`Delete status page "${page?.name ?? ""}"?`}
            description="Its host stays and answers 404 until it gets another page. This cannot be undone."
            confirmLabel="Delete status page"
            destructive
            pending={del.isPending}
            problem={del.error ? toProblem(del.error) : null}
            onOpenChange={(o) => !o && del.reset()}
            onConfirm={async () => {
              await del.mutateAsync(id);
              toast({ title: "Status page deleted", description: page?.name });
              onDone();
            }}
          />
        )}
        <DialogClose asChild>
          <Button variant="secondary">{readOnly ? "Close" : "Cancel"}</Button>
        </DialogClose>
        {!readOnly && (
          <Button type="submit" pending={pending}>
            {id ? "Save status page" : "Create status page"}
          </Button>
        )}
      </DialogFooter>
    </form>
  );
}

/**
 * Create (page undefined) or edit a status page; an existing page shows a preview of what its visitors see.
 * readOnly shows the stored values without save (no uptime:write).
 */
export function StatusPageDialog({
  open,
  onOpenChange,
  page,
  pages,
  hosts,
  readOnlyInstance = false,
  presetHost,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  /** A new page for this status host on the surrounding instance (no "Runs on"). */
  presetHost?: string;
  /** The page to edit; its instance is the surrounding InstanceProvider. */
  page?: Tagged<StatusPage>;
  /** All pages of every instance, to mark status hosts that already have one. */
  pages: Tagged<StatusPage>[];
  /** Hosts for the host select; null without hosts:read. */
  hosts: Tagged<Host>[] | null;
  /** The page's instance cannot take a change now (offline, other version). */
  readOnlyInstance?: boolean;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        wide
        title={page ? (readOnlyInstance ? page.name : `Edit "${page.name}"`) : "New status page"}
        description="A public page with the state and uptime of the monitors you choose, served by a status host under your domain."
      >
        {/* Remount per opened object; a background refetch of the same object does not reset the form. */}
        {open && (
          <RunsOnBody key={page ? `${page._instance ?? "local"}:${page.id}` : "new"} create={!page && !presetHost}>
            <StatusPageForm
              page={page}
              allPages={pages}
              allHosts={hosts}
              readOnlyInstance={readOnlyInstance}
              presetHost={presetHost}
              onDone={() => onOpenChange(false)}
            />
          </RunsOnBody>
        )}
      </DialogContent>
    </Dialog>
  );
}

/**
 * The status page of a status host, from the host form: opens the page that uses the host, or a new page for it, in
 * place (on the host's instance). Needs uptime:read on all resources (and uptime:write to change the page).
 */
export function HostStatusPageButton({ hostId }: { hostId: string }) {
  const inst = useInstance();
  const can = useCan();
  const readable = can("uptime:read", "*");
  const { nameOf } = useFleetInstances();
  const pages = useStatusPages(readable);
  const hosts = useHosts(readable);
  const [open, setOpen] = useState(false);
  if (!readable) return null;
  const tag = <T,>(x: T): Tagged<T> => ({ ...x, _instance: inst, _instanceName: nameOf(inst) });
  const all = (pages.data ?? []).map(tag);
  const page = all.find((p) => p.host_id === hostId);
  if (!page && !can("uptime:write", "*")) return null;
  return (
    <>
      <Button variant="secondary" size="sm" disabled={!pages.data} onClick={() => setOpen(true)}>
        {page ? `Edit status page “${page.name}”` : "Set up the status page"}
      </Button>
      <StatusPageDialog
        open={open}
        onOpenChange={setOpen}
        page={page}
        pages={all}
        hosts={hosts.data ? hosts.data.map(tag) : null}
        presetHost={page ? undefined : hostId}
      />
    </>
  );
}
