import { KeyRound, Plus, RotateCw, Trash2 } from "lucide-react";
import { useId, useState } from "react";
import { Controller, useFieldArray, useForm, useWatch, type UseFormReturn } from "react-hook-form";
import type { Problem } from "../../api/client";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { useInstance } from "../fleet/instance";
import { putAppEnv, useLifecycle, type App } from "./api";
import { envRows, envValueError, markStored, type EnvRow } from "./model";

type Values = { rows: EnvRow[] };

const nameRe = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const reserved = new Set(["PORT", "HOST", "HOSTNAME", "HOME", "TMPDIR", "PATH"]);

/** Client check of a name (the server checks the same, 422 invalid_input). */
function nameError(name: string, all: EnvRow[]): string | true {
  const n = name.trim();
  if (!nameRe.test(n)) return "Letters, digits and _, not starting with a digit (at most 128 characters).";
  if (reserved.has(n) || n.startsWith("NPME_")) return "npme sets this name itself.";
  if (all.filter((r) => r.name.trim() === n).length > 1) return "This name is listed twice.";
  return true;
}

function EnvRowFields({
  form,
  index,
  storedSecrets,
  onRemove,
  disabled,
}: {
  form: UseFormReturn<Values>;
  index: number;
  storedSecrets: ReadonlySet<string>;
  onRemove: () => void;
  disabled: boolean;
}) {
  const id = useId();
  const row = useWatch({ control: form.control, name: `rows.${index}` });
  const errors = form.formState.errors.rows?.[index];
  // A secret with the name of a stored secret keeps its value when the field stays empty (markStored).
  const keeps = row.secret && storedSecrets.has(row.name.trim());
  return (
    <li className="grid gap-2 border-b border-line py-3 last:border-b-0 sm:grid-cols-[minmax(0,14rem)_minmax(0,1fr)_auto_auto_auto] sm:items-start sm:gap-3">
      <div className="min-w-0">
        <label htmlFor={`${id}-name`} className="sr-only">
          Name, row {index + 1}
        </label>
        <Input
          id={`${id}-name`}
          mono
          placeholder="NAME"
          autoComplete="off"
          spellCheck={false}
          aria-invalid={errors?.name ? true : undefined}
          {...form.register(`rows.${index}.name`, {
            validate: (v, all) => nameError(v, all.rows),
          })}
        />
        {errors?.name && <p className="mt-1 text-[13px] text-danger">{errors.name.message}</p>}
      </div>
      <div className="min-w-0">
        <label htmlFor={`${id}-value`} className="sr-only">
          Value, row {index + 1}
        </label>
        <Input
          id={`${id}-value`}
          mono
          type={row.secret ? "password" : "text"}
          autoComplete={row.secret ? "new-password" : "off"}
          spellCheck={false}
          placeholder={keeps ? "Stored — leave empty to keep" : "value"}
          aria-invalid={errors?.value ? true : undefined}
          {...form.register(`rows.${index}.value`, {
            validate: (v, all) => envValueError({ ...all.rows[index], value: v }, storedSecrets) ?? true,
          })}
        />
        {errors?.value && <p className="mt-1 text-[13px] text-danger">{errors.value.message}</p>}
      </div>
      <div className="flex h-9 items-center gap-2">
        <Controller
          control={form.control}
          name={`rows.${index}.secret`}
          render={({ field }) => (
            <Checkbox
              id={`${id}-secret`}
              checked={field.value}
              disabled={disabled}
              onCheckedChange={(c) => field.onChange(c === true)}
            />
          )}
        />
        <label htmlFor={`${id}-secret`} className="text-sm">
          Secret<span className="sr-only">, row {index + 1}</span>
        </label>
      </div>
      <div className="flex h-9 items-center gap-2">
        <Controller
          control={form.control}
          name={`rows.${index}.preview`}
          render={({ field }) => (
            <Checkbox id={`${id}-preview`} checked={!!field.value} disabled={disabled} onCheckedChange={(c) => field.onChange(c === true)} />
          )}
        />
        <label htmlFor={`${id}-preview`} className="text-sm">
          Previews<span className="sr-only">, row {index + 1}</span>
        </label>
      </div>
      <Button type="button" variant="ghost" size="icon" className="text-danger" aria-label={`Remove ${row.name || "variable"}`} onClick={onRemove} disabled={disabled}>
        <Trash2 aria-hidden />
      </Button>
    </li>
  );
}

/**
 * Environment tab: the variables of the app. Secret values are write-only: after saving they show as "Stored" and an
 * empty field keeps them. The app gets a new environment with its next restart (restart without downtime).
 */
export function EnvTab({ app }: { app: App }) {
  const can = useCan();
  const inst = useInstance();
  const write = can("apps:write", "app", app.id);
  const life = useLifecycle();
  const latest = (): Values => ({ rows: envRows(app.env ?? []) });
  const form = useForm<Values>({ defaultValues: latest() });
  const rows = useFieldArray({ control: form.control, name: "rows" });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const [restart, setRestart] = useState(false);
  const guard = useStaleGuard(form, JSON.stringify(app.env ?? []), latest, pending);
  // Secrets the server holds now: only these can keep their value (by name).
  const storedSecrets = new Set((app.env ?? []).filter((e) => e.secret).map((e) => e.name));

  const save = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const res = await putAppEnv(app.id, markStored(v.rows, storedSecrets), inst);
      form.reset({ rows: envRows(res.vars ?? []) });
      setRestart(res.restart_required);
      toast({ title: "Environment saved", description: res.restart_required ? `${app.name} gets it with the next restart.` : app.name });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  const restartNow = () =>
    life.mutate(
      { id: app.id, action: "restart" },
      {
        onSuccess: () => {
          setRestart(false);
          toast({ title: "Restarting the app", description: `${app.name} switches to a new instance once it is healthy.` });
        },
        onError: (e) => {
          const p = toProblem(e);
          toast({ tone: "danger", title: p.detail ?? "Could not restart the app", description: p.hint });
        },
      },
    );

  return (
    <Card>
      <CardHeader
        title="Environment"
        description="Variables of the app process. npme sets PORT, HOST, HOSTNAME, HOME, TMPDIR and PATH itself. Secret values are never shown again after saving. “Previews”: preview versions from git branches get the variable too (default: production only)."
      />
      <CardContent>
        <form noValidate onSubmit={save} className="space-y-4">
          {guard.stale && <StaleNote what="environment" onReload={guard.reload} />}
          {restart && (
            <div role="status" className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-accent/30 bg-accent-soft/50 px-3.5 py-2.5 text-[13px]">
              <span className="min-w-0 flex-1">The app still runs with the old environment. A restart applies it without downtime.</span>
              <Button type="button" variant="secondary" size="sm" onClick={restartNow} pending={life.isPending}>
                <RotateCw aria-hidden />
                Restart now
              </Button>
            </div>
          )}
          {rows.fields.length === 0 ? (
            <p className="flex items-center gap-2 text-sm text-muted">
              <KeyRound className="size-4" aria-hidden />
              No variables yet.
            </p>
          ) : (
            <fieldset disabled={!write} className="min-w-0">
              <legend className="sr-only">Variables</legend>
              <div className="hidden gap-3 pb-1 text-xs font-medium text-muted sm:grid sm:grid-cols-[minmax(0,14rem)_minmax(0,1fr)_auto_auto_auto]">
                <span>Name</span>
                <span>Value</span>
                <span className="w-[4.5rem]" />
                <span className="w-[5.5rem]" />
                <span className="w-9" />
              </div>
              <ul>
                {rows.fields.map((f, i) => (
                  <EnvRowFields key={f.id} form={form} index={i} storedSecrets={storedSecrets} onRemove={() => rows.remove(i)} disabled={!write} />
                ))}
              </ul>
            </fieldset>
          )}
          <ProblemAlert problem={problem} />
          {write && (
            <div className="flex flex-wrap justify-between gap-2">
              <Button type="button" variant="secondary" onClick={() => rows.append({ name: "", value: "", secret: false, stored: false, preview: false })}>
                <Plus aria-hidden />
                Add variable
              </Button>
              <Button type="submit" pending={pending}>
                Save environment
              </Button>
            </div>
          )}
        </form>
      </CardContent>
    </Card>
  );
}
