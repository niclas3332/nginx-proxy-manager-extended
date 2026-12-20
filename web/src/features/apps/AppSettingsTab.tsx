import { RotateCw, Trash2 } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { Controller, useForm, type FieldPath, type RegisterOptions, type UseFormReturn } from "react-hook-form";
import { Link, useNavigate } from "react-router";
import type { Problem } from "../../api/client";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { FormField } from "../../components/FormField";
import { ListInput } from "../../components/ListInput";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { toast } from "../../components/ui/toast";
import { fieldErrors, problemCode, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { useInstance, useInstancePath, useListPath } from "../fleet/instance";
import { nameRules } from "../sites/NewSiteDialog";
import { updateApp, useDeleteApp, useLifecycle, useRuntimes, type App, type AppInput } from "./api";
import { runtimeLabel } from "./model";

/** Form values; field names follow the API's field errors ("limits.processes", "php.max_children", …). */
type Values = {
  name: string;
  runtime: string;
  start_command: string;
  build_command: string;
  health_path: string;
  restart_policy: "always" | "on-failure";
  start_timeout_seconds: number;
  stop_timeout_seconds: number;
  connect_ports: string[];
  keep_versions: number;
  memory_warn_mb: number;
  memory_limit_mb: number;
  memory_limit_seconds: number;
  max_body_mb: number;
  preview_memory_mb: number;
  preview_connect_ports: string[];
  limits: { processes: number; open_files: number; file_size_mb: number };
  php: { document_root: string; max_children: number; max_execution_seconds: number; memory_limit_mb: number; upload_max_mb: number };
};

function toValues(a: App): Values {
  const c = a.config;
  return {
    name: a.name,
    runtime: a.runtime.version,
    start_command: c.start_command,
    build_command: c.build_command,
    health_path: c.health_path,
    restart_policy: c.restart_policy === "on-failure" ? "on-failure" : "always",
    start_timeout_seconds: c.start_timeout_seconds,
    stop_timeout_seconds: c.stop_timeout_seconds,
    connect_ports: (c.connect_ports ?? []).map(String),
    keep_versions: c.keep_versions,
    memory_warn_mb: c.memory_warn_mb,
    memory_limit_mb: c.memory_limit_mb,
    memory_limit_seconds: c.memory_limit_seconds,
    max_body_mb: c.max_body_mb || 1,
    preview_memory_mb: c.preview_memory_mb,
    preview_connect_ports: (c.preview_connect_ports ?? []).map(String),
    limits: { ...c.limits },
    php: { ...c.php },
  };
}

/** PUT body: name, runtime and the whole config (omitted fields would get their defaults). */
function toBody(a: App, v: Values): AppInput {
  const php = a.runtime.kind === "php";
  return {
    name: v.name.trim(),
    runtime: { kind: a.runtime.kind, version: v.runtime },
    config: {
      ...(php ? {} : { start_command: v.start_command, health_path: v.health_path.trim(), max_body_mb: v.max_body_mb }),
      build_command: v.build_command,
      restart_policy: v.restart_policy,
      start_timeout_seconds: v.start_timeout_seconds,
      stop_timeout_seconds: v.stop_timeout_seconds,
      connect_ports: v.connect_ports.map(Number),
      keep_versions: v.keep_versions,
      memory_warn_mb: v.memory_warn_mb,
      memory_limit_mb: v.memory_limit_mb,
      memory_limit_seconds: v.memory_limit_seconds,
      preview_memory_mb: v.preview_memory_mb,
      preview_connect_ports: v.preview_connect_ports.map(Number),
      limits: { ...v.limits },
      ...(php && { php: { ...v.php, document_root: v.php.document_root.trim() } }),
    },
  };
}

/** Integer rule: min–max, or 0 when zeroOff (the field is off). */
function intRule(min: number, max: number, zeroOff = false): RegisterOptions<Values> {
  return {
    valueAsNumber: true,
    validate: (v) => {
      const n = Number(v);
      if (Number.isInteger(n) && ((zeroOff && n === 0) || (n >= min && n <= max))) return true;
      return zeroOff ? `Enter 0 (off) or a number from ${min} to ${max}.` : `Enter a number from ${min} to ${max}.`;
    },
  };
}

const portsRule = (ports: string[]) =>
  ports.length > 32
    ? "At most 32 ports."
    : ports.every((p) => /^\d+$/.test(p) && Number(p) >= 1 && Number(p) <= 65535) || "Ports are numbers from 1 to 65535.";

/** Field errors of an update-app problem at the inputs; the rest stays in the alert. */
function place(p: Problem, fields: ReadonlySet<string>): { fields: [FieldPath<Values>, string][]; alert: Problem | null } {
  const text = [p.detail, p.hint].filter(Boolean).join(" ");
  if (p.code === "name_taken") return { fields: [["name", text]], alert: null };
  if (p.code === "runtime_not_installed") return { fields: [["runtime", text]], alert: null };
  const placed: [FieldPath<Values>, string][] = [];
  let other = false;
  for (const [k, msg] of Object.entries(fieldErrors(p))) {
    const name = k
      .replace(/^config\./, "")
      .replace(/^runtime\..*/, "runtime")
      .replace(/^(preview_)?connect_ports\.\d+$/, "$1connect_ports");
    if (fields.has(name)) placed.push([name as FieldPath<Values>, msg]);
    else other = true;
  }
  return { fields: placed, alert: other || placed.length === 0 ? p : null };
}

function NumberField({
  form,
  name,
  label,
  help,
  rule,
  unit,
}: {
  form: UseFormReturn<Values>;
  name: FieldPath<Values>;
  label: string;
  help: ReactNode;
  rule: RegisterOptions<Values>;
  unit?: string;
}) {
  return (
    <FormField label={unit ? `${label} (${unit})` : label} help={help} error={form.getFieldState(name, form.formState).error?.message}>
      <Input type="number" inputMode="numeric" className="sm:max-w-40" {...form.register(name, rule)} />
    </FormField>
  );
}

function Section({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  return (
    <Card>
      <CardHeader title={title} description={description} />
      <CardContent className="grid gap-5 sm:grid-cols-2">{children}</CardContent>
    </Card>
  );
}

function SettingsForm({ app }: { app: App }) {
  const can = useCan();
  const inst = useInstance();
  const listPath = useListPath();
  const write = can("apps:write", "app", app.id);
  const php = app.runtime.kind === "php";
  const life = useLifecycle();
  const runtimes = useRuntimes();
  const form = useForm<Values>({ defaultValues: toValues(app) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const [restart, setRestart] = useState(false);
  // update-app replaces name, runtime and config: their values are the version of this form.
  const version = JSON.stringify(toValues(app));
  const guard = useStaleGuard(form, version, () => toValues(app), pending);
  const errorOf = (name: FieldPath<Values>) => form.getFieldState(name, form.formState).error?.message;

  // Installed versions of the app's runtime kind; the current one stays even when it is not listed.
  const runtimeOptions = useMemo(() => {
    const list = (runtimes.data?.installed ?? []).filter((r) => r.kind === app.runtime.kind && r.status === "installed");
    const opts = list.map((r) => ({ value: r.version, label: runtimeLabel(r) }));
    if (!opts.some((o) => o.value === app.runtime.version)) opts.unshift({ value: app.runtime.version, label: runtimeLabel(app.runtime) });
    return opts;
  }, [runtimes.data, app.runtime]);

  const fields = useMemo(
    () =>
      new Set<string>([
        "name",
        "runtime",
        "build_command",
        "restart_policy",
        "start_timeout_seconds",
        "stop_timeout_seconds",
        "connect_ports",
        "keep_versions",
        "memory_warn_mb",
        "memory_limit_mb",
        "memory_limit_seconds",
        "preview_memory_mb",
        "preview_connect_ports",
        "limits.processes",
        "limits.open_files",
        "limits.file_size_mb",
        ...(php
          ? ["php.document_root", "php.max_children", "php.max_execution_seconds", "php.memory_limit_mb", "php.upload_max_mb"]
          : ["start_command", "health_path", "max_body_mb"]),
      ]),
    [php],
  );

  const save = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const res = await updateApp(app.id, toBody(app, v), inst);
      form.reset(toValues(res.app));
      setRestart(res.restart_required);
      toast({ title: "App settings saved", description: res.restart_required ? `${res.app.name} uses some of them after the next restart.` : res.app.name });
    } catch (e) {
      const p = toProblem(e);
      const placed = place(p, fields);
      for (const [name, message] of placed.fields) form.setError(name, { type: "server", message });
      setProblem(placed.alert ?? { status: p.status, code: p.code, detail: "Fix the fields marked in red, then save again." });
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
    <form noValidate onSubmit={save} className="space-y-6">
      {guard.stale && <StaleNote what="app" onReload={guard.reload} />}
      {restart && (
        <div role="status" className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-accent/30 bg-accent-soft/50 px-3.5 py-2.5 text-[13px]">
          <span className="min-w-0 flex-1">The running instance still uses the old start command, runtime or limits. A restart applies them without downtime.</span>
          <Button type="button" variant="secondary" size="sm" onClick={restartNow} pending={life.isPending}>
            <RotateCw aria-hidden />
            Restart now
          </Button>
        </div>
      )}
      <fieldset disabled={!write} className="min-w-0 space-y-6">
        <legend className="sr-only">App settings</legend>
        <Section title="General" description="A new name changes the name the CLI and deploys use; the ID stays.">
          <FormField label="Name" required error={errorOf("name")} help="1 to 63 lower-case letters, digits and hyphens.">
            <Input mono autoComplete="off" spellCheck={false} {...form.register("name", nameRules)} />
          </FormField>
          <FormField
            label="Runtime version"
            required
            error={errorOf("runtime")}
            help={
              <>
                Installed {php ? "PHP" : "Node.js"} versions. Install others on the{" "}
                <Link to={listPath("/apps/runtimes")} className="text-accent underline-offset-2 hover:underline">
                  Runtimes
                </Link>{" "}
                tab.
              </>
            }
          >
            <Controller
              control={form.control}
              name="runtime"
              render={({ field }) => <Select value={field.value} onValueChange={field.onChange} options={runtimeOptions} className="sm:max-w-64" />}
            />
          </FormField>
        </Section>

        <Section
          title="Commands"
          description={php ? "php-fpm serves the app; npme checks it with a FastCGI ping." : "npme starts the app with the start command in its folder and checks the health path."}
        >
          {!php && (
            <FormField label="Start command" required error={errorOf("start_command")} help="Shell command in the app folder, for example npm start or node server.js.">
              <Input
                mono
                autoComplete="off"
                spellCheck={false}
                {...form.register("start_command", { validate: (v) => v.trim() !== "" || "Enter a start command." })}
              />
            </FormField>
          )}
          <FormField label="Build command" error={errorOf("build_command")} help="Optional. Runs in the sandbox after each upload, for example npm ci && npm run build.">
            <Input mono autoComplete="off" spellCheck={false} placeholder="none" {...form.register("build_command")} />
          </FormField>
          {!php && (
            <FormField label="Health path" required error={errorOf("health_path")} help="Any status below 500 counts as healthy.">
              <Input
                mono
                autoComplete="off"
                spellCheck={false}
                {...form.register("health_path", { validate: (v) => /^\/(?!\/)\S*$/.test(v.trim()) || "Start with / and use no spaces." })}
              />
            </FormField>
          )}
        </Section>

        <Section title="Restarts and timeouts">
          <FormField label="Restart policy" error={errorOf("restart_policy")} help="Always: also after a clean exit. On failure: only after a crash.">
            <Controller
              control={form.control}
              name="restart_policy"
              render={({ field }) => (
                <Select
                  value={field.value}
                  onValueChange={field.onChange}
                  options={[
                    { value: "always", label: "Always" },
                    { value: "on-failure", label: "On failure" },
                  ]}
                  className="sm:max-w-64"
                />
              )}
            />
          </FormField>
          <NumberField form={form} name="start_timeout_seconds" label="Start timeout" unit="seconds" help="Time to become healthy after a start, 5 to 600." rule={intRule(5, 600)} />
          <NumberField form={form} name="stop_timeout_seconds" label="Stop timeout" unit="seconds" help="Time between SIGTERM and SIGKILL, 1 to 60." rule={intRule(1, 60)} />
        </Section>

        <Section title="Network" description="Landlock limits the ports, not the addresses: an allowed port works for every server, also in your network.">
          <FormField
            label="Outgoing ports"
            error={errorOf("connect_ports")}
            help="TCP ports the app may connect to, for example 443 for HTTPS APIs or 5432 for Postgres. DNS (53) always works. Empty: none."
          >
            <Controller
              control={form.control}
              name="connect_ports"
              rules={{ validate: portsRule }}
              render={({ field }) => <ListInput value={field.value} onChange={field.onChange} placeholder="443" />}
            />
          </FormField>
          {!php && (
            <NumberField
              form={form}
              name="max_body_mb"
              label="Largest request body"
              unit="MiB"
              help="nginx answers larger requests (uploads, form posts) with 413. 1 to 10240; 1 is nginx's default."
              rule={intRule(1, 10240)}
            />
          )}
        </Section>

        <Section title="Memory" description="npme measures the memory of all processes of the app user every 5 seconds.">
          <NumberField form={form} name="memory_warn_mb" label="Warning above" unit="MiB" help="Sends a notification. 0 = off, else 1 to 65536." rule={intRule(1, 65536, true)} />
          <NumberField
            form={form}
            name="memory_limit_mb"
            label="Restart above"
            unit="MiB"
            help={`Restarts the app when it stays above this. 0 = off, else 32 to 65536.${php ? "" : " Node.js gets --max-old-space-size of 75 %."}`}
            rule={intRule(32, 65536, true)}
          />
          <NumberField form={form} name="memory_limit_seconds" label="Above the limit for" unit="seconds" help="How long the app may stay above the restart limit, 5 to 600." rule={intRule(5, 600)} />
        </Section>

        <Section title="Previews" description="Every preview runs as its own user. These limits apply with the next start of a preview and to preview builds.">
          <NumberField
            form={form}
            name="preview_memory_mb"
            label="Preview restart above"
            unit="MiB"
            help="Restarts a preview that stays above this for the time set under Memory. 0 = the app's restart limit, else 32 to 65536."
            rule={intRule(32, 65536, true)}
          />
          <FormField
            label="Preview outgoing ports"
            error={errorOf("preview_connect_ports")}
            help="TCP ports previews and preview builds may connect to. Empty: the same as the app."
          >
            <Controller
              control={form.control}
              name="preview_connect_ports"
              rules={{ validate: portsRule }}
              render={({ field }) => <ListInput value={field.value} onChange={field.onChange} placeholder="same as the app" />}
            />
          </FormField>
        </Section>

        <Section title="Limits" description="Per app user; they apply with the next restart.">
          <NumberField form={form} name="limits.processes" label="Processes and threads" help="16 to 4096." rule={intRule(16, 4096)} />
          <NumberField form={form} name="limits.open_files" label="Open files per process" help="256 to 65536." rule={intRule(256, 65536)} />
          <NumberField form={form} name="limits.file_size_mb" label="Largest file" unit="MiB" help="Largest file the app may write, 1 to 102400." rule={intRule(1, 102400)} />
        </Section>

        {php && (
          <Section title="PHP" description="Options of the php-fpm pool of this app.">
            <FormField
              label="Document root"
              error={errorOf("php.document_root")}
              help="Folder of the app that nginx serves, like public or web/public. Empty: the whole app folder."
            >
              <Input
                mono
                autoComplete="off"
                spellCheck={false}
                placeholder="whole app folder"
                {...form.register("php.document_root", {
                  validate: (v) => v.trim() === "" || /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/.test(v.trim()) || "A relative folder like public (letters, digits, . _ -).",
                })}
              />
            </FormField>
            <NumberField form={form} name="php.max_children" label="php-fpm workers" help="Requests handled at the same time, 1 to 50." rule={intRule(1, 50)} />
            <NumberField form={form} name="php.max_execution_seconds" label="Max execution time" unit="seconds" help="1 to 3600." rule={intRule(1, 3600)} />
            <NumberField form={form} name="php.memory_limit_mb" label="PHP memory limit" unit="MiB" help="Per request, 16 to 4096." rule={intRule(16, 4096)} />
            <NumberField form={form} name="php.upload_max_mb" label="Largest upload" unit="MiB" help="Request body and upload, 1 to 1024." rule={intRule(1, 1024)} />
          </Section>
        )}

        <Section title="Versions">
          <NumberField
            form={form}
            name="keep_versions"
            label="Versions to keep"
            help="1 to 20. Older versions are deleted; the live and the previous version are always kept."
            rule={intRule(1, 20)}
          />
        </Section>
      </fieldset>

      <ProblemAlert problem={problem} />
      {write ? (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" pending={pending} disabled={!form.formState.isDirty}>
            Save settings
          </Button>
          {form.formState.isDirty && (
            <Button
              type="button"
              variant="ghost"
              disabled={pending}
              onClick={() => {
                form.reset();
                setProblem(null);
              }}
            >
              Discard changes
            </Button>
          )}
        </div>
      ) : (
        <p className="text-[13px] text-muted">You can see these settings, but changing them needs the apps:write permission.</p>
      )}
    </form>
  );
}

/** Danger zone: delete the app. A host that serves it gives 409 in_use; the dialog then lists the hosts. */
function DangerZone({ app }: { app: App }) {
  const navigate = useNavigate();
  const listPath = useListPath();
  const path = useInstancePath();
  const can = useCan();
  const del = useDeleteApp();
  const problem = del.error ? toProblem(del.error) : null;
  const hosts = app.hosts ?? [];
  if (!can("apps:delete", "app", app.id)) return null;
  return (
    <Card className="border-danger/40">
      <CardHeader title="Danger zone" />
      <CardContent className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 text-sm">
          <p className="font-medium">Delete this app</p>
          <p className="text-[13px] text-muted">
            Stops the app and deletes it with all versions, files, logs, its data folder and its environment. This cannot be undone.
          </p>
        </div>
        <ConfirmDialog
          trigger={
            <Button variant="destructive">
              <Trash2 aria-hidden />
              Delete app
            </Button>
          }
          title={`Delete app "${app.name}"?`}
          description="npme stops the app and deletes all its versions, files, logs, its data folder and its environment. This cannot be undone."
          confirmLabel="Delete app"
          destructive
          pending={del.isPending}
          problem={problem}
          onOpenChange={(o) => !o && del.reset()}
          onConfirm={async () => {
            await del.mutateAsync(app.id);
            toast({ title: "App deleted", description: app.name });
            navigate(listPath("/apps"));
          }}
        >
          {problemCode(del.error) === "in_use" && hosts.length > 0 && (
            <div className="mb-3 rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px]">
              <p className="mb-1.5">Delete these hosts or give them another app first:</p>
              <ul className="space-y-1">
                {hosts.map((h) => (
                  <li key={h.id}>
                    <Link to={path(`/hosts/${h.id}`)} className="font-mono text-accent underline-offset-2 hover:underline">
                      {(h.domains ?? []).join(", ") || h.id}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </ConfirmDialog>
      </CardContent>
    </Card>
  );
}

/**
 * Settings tab: commands, health, restart policy, timeouts, outgoing ports, memory limits, limits, PHP options and
 * kept versions (update-app replaces them all), and the danger zone.
 */
export function AppSettingsTab({ app }: { app: App }) {
  return (
    <div className="space-y-6">
      <SettingsForm app={app} />
      <DangerZone app={app} />
    </div>
  );
}
