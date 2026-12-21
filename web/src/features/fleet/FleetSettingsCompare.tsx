import { Copy, Pencil } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogTrigger } from "../../components/ui/dialog";
import { Select } from "../../components/ui/select";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toProblem } from "../../lib/problem";
import type { InstanceRef } from "./instance";
import type { ListInstance, Tagged } from "./merge";
import { applyTargets, compareField, type ApplyOutcome, type CompareField } from "./settingsCompare";

export type { CompareField } from "./settingsCompare";

const refKey = (r: InstanceRef) => r ?? "local";

/**
 * The settings of every instance under All on a controller: a value the instances share is shown once ("All
 * instances"), a differing value per instance. "Edit" opens one instance's form (onEdit); "Apply to all instances"
 * (apply, optional) copies the values of one instance to every other one, only the fields without perInstance (never
 * secrets), and lists per instance whether it was saved, failed or skipped (offline, another version, no answer).
 */
export function FleetSettingsCompare<T>({
  rows,
  instances,
  fields,
  what,
  onEdit,
  apply,
  canWrite = true,
}: {
  rows: Tagged<T>[];
  instances: ListInstance[] | null;
  fields: CompareField<T>[];
  /** Lower-case name of the settings ("backup settings"). */
  what: string;
  onEdit?: (instance: InstanceRef) => void;
  /** Saves the values of source (only the fields without perInstance) on target. */
  apply?: (source: Tagged<T>, target: Tagged<T>) => Promise<unknown>;
  canWrite?: boolean;
}) {
  const readOnly = new Set((instances ?? []).filter((i) => i.state === "offline" || i.state === "version_mismatch").map((i) => i.id));
  return (
    <div className="space-y-4">
      <div className="overflow-x-auto">
        <Table>
          <THead>
            <TR>
              <TH>Setting</TH>
              <TH>Value</TH>
            </TR>
          </THead>
          <TBody>
            {fields.map((f) => {
              const c = compareField(rows, f.show);
              return (
                <TR key={f.key}>
                  <TD className="align-top text-[13px] font-medium">
                    {f.label}
                    {f.perInstance && <span className="block text-xs font-normal text-muted">Per instance</span>}
                  </TD>
                  <TD className="text-[13px]">
                    {c.same ? (
                      <span className="flex flex-wrap items-center gap-2">
                        <span className="break-all">{c.value || "–"}</span>
                        {rows.length > 1 && <Badge tone="ok">All instances</Badge>}
                      </span>
                    ) : (
                      <ul className="space-y-0.5">
                        {c.values.map((v) => (
                          <li key={refKey(v.instance)} className="flex flex-wrap gap-x-2">
                            <span className="text-muted">{v.name}:</span>
                            <span className="break-all">{v.value || "–"}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </TD>
                </TR>
              );
            })}
          </TBody>
        </Table>
      </div>
      {canWrite && (onEdit || apply) && rows.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          {onEdit &&
            rows.map((r) => (
              <Button key={refKey(r._instance)} variant="secondary" size="sm" disabled={readOnly.has(refKey(r._instance))} onClick={() => onEdit(r._instance)}>
                <Pencil aria-hidden />
                Edit on {r._instanceName}
              </Button>
            ))}
          {apply && rows.length > 1 && <ApplyToAll rows={rows} instances={instances} fields={fields} what={what} apply={apply} />}
        </div>
      )}
    </div>
  );
}

function ApplyToAll<T>({
  rows,
  instances,
  fields,
  what,
  apply,
}: {
  rows: Tagged<T>[];
  instances: ListInstance[] | null;
  fields: CompareField<T>[];
  what: string;
  apply: (source: Tagged<T>, target: Tagged<T>) => Promise<unknown>;
}) {
  const [open, setOpen] = useState(false);
  const [sourceKey, setSourceKey] = useState(refKey(rows[0]._instance));
  const [running, setRunning] = useState(false);
  const [results, setResults] = useState<ApplyOutcome[] | null>(null);
  const source = rows.find((r) => refKey(r._instance) === sourceKey) ?? rows[0];
  const copied = fields.filter((f) => !f.perInstance);
  const kept = fields.filter((f) => f.perInstance);

  const run = async () => {
    setRunning(true);
    const { targets, skipped } = applyTargets(rows, instances, source._instance);
    const done = await Promise.all(
      targets.map(async (t): Promise<ApplyOutcome> => {
        try {
          await apply(source, t);
          return { instance: t._instance, name: t._instanceName, state: "saved", detail: "" };
        } catch (e) {
          const p = toProblem(e);
          return { instance: t._instance, name: t._instanceName, state: "failed", detail: p.detail ?? p.code ?? "failed" };
        }
      }),
    );
    setResults([...done, ...skipped]);
    setRunning(false);
  };

  let body: ReactNode;
  if (results) {
    body = (
      <ul className="space-y-1.5 text-sm" aria-label="Result per instance">
        {results.map((r) => (
          <li key={refKey(r.instance)} className="flex flex-wrap items-center gap-2">
            <Badge tone={r.state === "saved" ? "ok" : r.state === "failed" ? "danger" : "neutral"} dot>
              {r.state === "saved" ? "Saved" : r.state === "failed" ? "Failed" : "Skipped"}
            </Badge>
            <span className="font-medium">{r.name}</span>
            {r.detail && <span className="text-[13px] text-muted">{r.detail}</span>}
          </li>
        ))}
        {results.length === 0 && <li className="text-muted">No other instance.</li>}
      </ul>
    );
  } else {
    body = (
      <div className="space-y-4 text-sm">
        <label className="block space-y-1.5">
          <span className="font-medium">Copy the values of</span>
          <Select value={sourceKey} onValueChange={setSourceKey} options={rows.map((r) => ({ value: refKey(r._instance), label: r._instanceName }))} />
        </label>
        <ul className="space-y-0.5 text-[13px]">
          {copied.map((f) => (
            <li key={f.key}>
              <span className="text-muted">{f.label}:</span> {f.show(source) || "–"}
            </li>
          ))}
        </ul>
        {kept.length > 0 && (
          <p className="text-[13px] text-muted">Every instance keeps its own {kept.map((f) => f.label.toLowerCase()).join(", ")}. Secrets are never copied.</p>
        )}
      </div>
    );
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) setResults(null);
      }}
    >
      <DialogTrigger asChild>
        <Button variant="secondary" size="sm">
          <Copy aria-hidden />
          Apply to all instances
        </Button>
      </DialogTrigger>
      <DialogContent title={`Apply ${what} to all instances`} description="Saves these values on every other instance that is online.">
        {body}
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="secondary">{results ? "Close" : "Cancel"}</Button>
          </DialogClose>
          {!results && (
            <Button pending={running} onClick={() => void run()}>
              Apply to all instances
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
