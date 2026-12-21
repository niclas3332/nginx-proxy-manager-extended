import { useId, type ReactNode } from "react";
import { Controller, type Control, type FieldPath, type FieldValues } from "react-hook-form";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
import { Switch } from "../../components/ui/switch";
import { DataTable, type Column } from "../../components/ui/data-table";
import { toast } from "../../components/ui/toast";
import { formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useSetRuleOverrides } from "./api";
import { ruleTitle } from "./model";

/**
 * One rule on the Rules page: title, its switch, the plain-English sentence, the counters and (on a managed instance)
 * "Turn off on this instance". children are the rule's settings.
 */
export function RuleCard({
  title,
  scope,
  sentence,
  toggle,
  counter,
  offHere,
  override,
  locked = false,
  children,
}: {
  title: string;
  /** Under All: where the rule is on (fleet scope badge). */
  scope?: ReactNode;
  sentence: ReactNode;
  /** The rule's switch (FormSwitch). */
  toggle?: ReactNode;
  /** "N hits · M blocks in the last 24 h" (with links to the hits and blocks). */
  counter?: ReactNode;
  offHere?: boolean;
  /** "Turn off on this instance" of a managed instance. */
  override?: ReactNode;
  /** The switch and the settings are read-only (shared rules, no settings:write); override stays usable. */
  locked?: boolean;
  children?: ReactNode;
}) {
  return (
    <Card>
      <div className="flex items-start gap-4 border-b border-line px-5 py-4">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-[15px] font-semibold">{title}</h2>
            {offHere && <Badge tone="warn">Off on this instance</Badge>}
            {scope}
          </div>
          <p className="mt-0.5 max-w-prose text-sm text-muted">{sentence}</p>
          {counter && <p className="mt-1 text-[13px] text-muted tabular-nums">{counter}</p>}
        </div>
        {toggle && (
          <fieldset disabled={locked} className="mt-0.5 shrink-0">
            {toggle}
          </fieldset>
        )}
      </div>
      {(children || override) && (
        <CardContent className="space-y-5">
          {children && (
            <fieldset disabled={locked} className="min-w-0 space-y-5">
              {children}
            </fieldset>
          )}
          {override && <div className="flex justify-end">{override}</div>}
        </CardContent>
      )}
    </Card>
  );
}

/** A switch bound to one boolean field of a form, named by label for screen readers. */
export function FormSwitch<V extends FieldValues>({ control, name, label }: { control: Control<V>; name: FieldPath<V>; label: string }) {
  return (
    <Controller
      control={control}
      name={name}
      render={({ field }) => <Switch checked={field.value === true} onCheckedChange={field.onChange} aria-label={label} />}
    />
  );
}

/** A labelled switch row with a help text (settings inside a card). */
export function SwitchRow<V extends FieldValues>({ control, name, label, help }: { control: Control<V>; name: FieldPath<V>; label: string; help: ReactNode }) {
  const id = useId();
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
        <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
          {help}
        </p>
      </div>
      <Controller
        control={control}
        name={name}
        render={({ field }) => <Switch id={id} checked={field.value === true} onCheckedChange={field.onChange} aria-describedby={`${id}-help`} className="mt-0.5" />}
      />
    </div>
  );
}

/** "Turn off on this instance" / "Turn on again" of a shared rule (update-scanner-rule-overrides on the current instance). */
export function OverrideButton({ id, overrides }: { id: string; overrides: string[] }) {
  const set = useSetRuleOverrides();
  const off = overrides.includes(id);
  return (
    <Button
      type="button"
      variant="secondary"
      size="sm"
      pending={set.isPending}
      onClick={() =>
        set.mutate(off ? overrides.filter((x) => x !== id) : [...overrides, id], {
          onSuccess: () => toast({ title: off ? "Rule on again on this instance" : "Rule turned off on this instance", description: ruleTitle(id) }),
          onError: (e) => toast({ title: "Could not change the rule", description: toProblem(e).detail, tone: "danger" }),
        })
      }
    >
      {off ? "Turn on again on this instance" : "Turn off on this instance"}
    </Button>
  );
}

export type LimitRow = { key: string; host: string; instance?: string; rate: number; conn: number };

/** Per-host answers nginx limited in the last 24 h (429 of a request rate, 503 of a connection limit). */
export function LimitsTable({ rows, showInstance, only }: { rows: LimitRow[]; showInstance: boolean; only?: "rate" }) {
  const list = only === "rate" ? rows.filter((r) => r.rate > 0) : rows;
  if (list.length === 0) return <p className="text-[13px] text-muted">No host was limited.</p>;
  const columns: Column<LimitRow>[] = [
    {
      key: "host",
      header: "Host",
      sort: (r) => r.host,
      className: "max-w-64",
      cell: (r) => (
        <span className="block truncate text-[13px]" title={r.host}>
          {r.host}
        </span>
      ),
    },
  ];
  if (showInstance) columns.push({ key: "instance", header: "Instance", sort: (r) => r.instance, className: "max-w-32 truncate text-[13px]", cell: (r) => r.instance });
  columns.push({ key: "rate", header: "429 answers", sort: { value: (r) => r.rate, desc: true }, className: "text-right text-[13px] tabular-nums", cell: (r) => formatNumber(r.rate) });
  if (only !== "rate") columns.push({ key: "conn", header: "503 answers", sort: { value: (r) => r.conn, desc: true }, className: "text-right text-[13px] tabular-nums", cell: (r) => formatNumber(r.conn) });
  return (
    <DataTable
      rows={list}
      rowKey={(r) => r.key}
      columns={columns}
      search={(r) => [r.host, r.instance]}
      filters={showInstance ? [{ key: "instance", label: "Instance", value: (r) => r.instance }] : []}
      initial={{ sort: { key: "rate", dir: "desc" } }}
      label="Search limited hosts"
      placeholder="Search host"
      what="hosts"
    />
  );
}
