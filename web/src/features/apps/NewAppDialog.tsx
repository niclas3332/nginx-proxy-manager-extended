import { Download, LoaderCircle } from "lucide-react";
import { useMemo, useState } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import { useNavigate } from "react-router";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { SkeletonRows } from "../../components/ui/skeleton";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { instancePath, useInstance } from "../fleet/instance";
import { RunsOnBody } from "../fleet/listUtil";
import { nameRules } from "../sites/NewSiteDialog";
import { createApp, useInstallRuntime, useRuntimes, type App, type AppInput } from "./api";
import type { components } from "../../api/schema";
import { useCan } from "../auth/useMe";
import { runtimeLabel } from "./model";

type RuntimeList = components["schemas"]["ListRuntimesOutputBody"];

type Values = { name: string; runtime: string; startCommand: string; buildCommand: string; healthPath: string };

type Placed = Partial<Record<keyof Values, string>> & { alert: Problem | null };

const fieldOf: Record<string, keyof Values> = {
  name: "name",
  runtime: "runtime",
  "runtime.kind": "runtime",
  "runtime.version": "runtime",
  start_command: "startCommand",
  "config.start_command": "startCommand",
  build_command: "buildCommand",
  "config.build_command": "buildCommand",
  health_path: "healthPath",
  "config.health_path": "healthPath",
};

/** Field errors of a create-app problem at the inputs; the rest stays in the alert. */
function place(p: Problem): Placed {
  if (p.code === "name_taken") return { name: [p.detail, p.hint].filter(Boolean).join(" "), alert: null };
  if (p.code === "runtime_not_installed") return { runtime: [p.detail, p.hint].filter(Boolean).join(" "), alert: null };
  const out: Placed = { alert: null };
  let other = false;
  for (const [k, msg] of Object.entries(fieldErrors(p))) {
    const f = fieldOf[k];
    if (f) out[f] ??= msg;
    else other = true;
  }
  if (other || Object.keys(out).length === 1) out.alert = p;
  return out;
}

/**
 * Install buttons for the newest Node.js LTS and the newest PHP version of the current instance, right in the "New
 * app" dialog (no detour to the Runtimes tab). The runtimes list refetches every 5 s while one installs.
 */
function QuickInstall({ data }: { data: RuntimeList }) {
  const can = useCan();
  const install = useInstallRuntime();
  const installing = (data.installed ?? []).find((r) => r.status === "installing");
  const failed = (data.installed ?? []).filter((r) => r.status === "failed");
  const available = data.available ?? [];
  const picks = [available.find((a) => a.kind === "node" && a.lts !== ""), available.find((a) => a.kind === "php")].filter((a) => a !== undefined);
  if (installing) {
    return (
      <p role="status" className="flex items-center gap-2 rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-sm">
        <LoaderCircle className="size-4 animate-spin text-accent" aria-hidden />
        Installing {runtimeLabel(installing)}… This usually takes under a minute.
      </p>
    );
  }
  if (!can("apps:write", "app", "*")) return <p className="text-[13px] text-muted">Installing a runtime needs the apps:write permission.</p>;
  return (
    <div className="space-y-2">
      {failed.length > 0 && <p className="text-[13px] text-danger">The last install of {failed.map(runtimeLabel).join(", ")} failed. Try again or pick another version.</p>}
      {data.error && <p className="text-[13px] text-warn">The Node.js versions could not be loaded: {data.error}</p>}
      <div className="flex flex-wrap gap-2">
        {picks.map((a) => (
          <Button
            key={`${a.kind}@${a.version}`}
            variant="secondary"
            pending={install.isPending && install.variables?.version === a.version && install.variables.kind === a.kind}
            disabled={install.isPending}
            onClick={() =>
              install.mutate(
                { kind: a.kind as "node" | "php", version: a.version },
                { onSuccess: () => toast({ title: "Installing the runtime", description: `${runtimeLabel(a)} downloads in the background.` }) },
              )
            }
          >
            <Download aria-hidden />
            Install {runtimeLabel(a)}
            {a.lts && <span className="text-xs font-normal text-muted">LTS</span>}
          </Button>
        ))}
        {picks.length === 0 && <p className="text-[13px] text-muted">No runtime version is available for this machine.</p>}
      </div>
      <ProblemAlert problem={install.error ? toProblem(install.error) : null} />
    </div>
  );
}

function NewAppForm({ onDone, onCreated }: { onDone: () => void; onCreated?: (a: App) => void }) {
  const navigate = useNavigate();
  const inst = useInstance();
  const runtimes = useRuntimes();
  const installed = useMemo(() => (runtimes.data?.installed ?? []).filter((r) => r.status === "installed"), [runtimes.data]);
  const form = useForm<Values>({ defaultValues: { name: "", runtime: "", startCommand: "npm start", buildCommand: "", healthPath: "/" } });
  const [problem, setProblem] = useState<Problem | null>(null);
  const placed = useMemo(() => (problem ? place(problem) : null), [problem]);
  const runtime = useWatch({ control: form.control, name: "runtime" });
  const node = runtime.startsWith("node@");

  const save = form.handleSubmit(async (v) => {
    setProblem(null);
    const [kind, version] = v.runtime.split("@") as ["node" | "php", string];
    const body: AppInput = { name: v.name.trim(), runtime: { kind, version }, config: { build_command: v.buildCommand.trim() } };
    if (kind === "node") body.config = { ...body.config, start_command: v.startCommand.trim(), health_path: v.healthPath.trim() };
    try {
      const app = await createApp(body, inst);
      toast({ title: "App created", description: app.name });
      onDone();
      if (onCreated) onCreated(app);
      else navigate(instancePath(inst, `/apps/${app.id}/versions`));
    } catch (e) {
      setProblem(toProblem(e));
    }
  });

  if (runtimes.isPending) return <SkeletonRows />;
  if (runtimes.isError) return <ProblemAlert problem={toProblem(runtimes.error)} />;
  if (installed.length === 0) {
    return (
      <div className="space-y-4">
        <p className="text-sm text-muted">An app needs an installed runtime. Install one here; the form opens as soon as it is ready.</p>
        <QuickInstall data={runtimes.data} />
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="secondary">Cancel</Button>
          </DialogClose>
        </DialogFooter>
      </div>
    );
  }

  return (
    <form
      noValidate
      onSubmit={(e) => {
        // React passes events up through portals: from a dialog inside another form the submit must stop here.
        e.stopPropagation();
        void save(e);
      }}
      className="space-y-5"
    >
      <FormField
        label="Name"
        required
        help="Lower-case letters, digits and hyphens, for example “shop”. npme deploy --app uses it."
        error={form.formState.errors.name?.message ?? placed?.name}
      >
        <Input autoFocus placeholder="shop" autoComplete="off" spellCheck={false} {...form.register("name", nameRules)} />
      </FormField>
      <FormField label="Runtime" required error={form.formState.errors.runtime?.message ?? placed?.runtime}>
        <Controller
          control={form.control}
          name="runtime"
          rules={{ required: "Choose a runtime." }}
          render={({ field }) => (
            <Select
              value={field.value || undefined}
              onValueChange={field.onChange}
              placeholder="Choose a runtime…"
              options={installed.map((r) => ({ value: `${r.kind}@${r.version}`, label: runtimeLabel(r) }))}
            />
          )}
        />
      </FormField>
      <details className="-mt-3 text-[13px]">
        <summary className="cursor-pointer text-accent hover:underline">Install another runtime</summary>
        <div className="mt-2">
          <QuickInstall data={runtimes.data} />
        </div>
      </details>
      {node && (
        <FormField label="Start command" required help="Runs in the app folder, for example npm start or node server.js." error={form.formState.errors.startCommand?.message ?? placed?.startCommand}>
          <Input mono autoComplete="off" spellCheck={false} {...form.register("startCommand", { validate: (s) => s.trim() !== "" || "Enter a start command." })} />
        </FormField>
      )}
      <FormField
        label="Build command"
        help={node ? "Optional, runs after every upload, for example npm ci && npm run build." : "Optional, runs after every upload, for example composer install --no-dev."}
        error={placed?.buildCommand}
      >
        <Input mono autoComplete="off" spellCheck={false} {...form.register("buildCommand")} />
      </FormField>
      {node && (
        <FormField label="Health check path" help="Any status below 500 counts as healthy." error={form.formState.errors.healthPath?.message ?? placed?.healthPath} className="sm:max-w-sm">
          <Input mono autoComplete="off" spellCheck={false} {...form.register("healthPath", { validate: (s) => s.trim().startsWith("/") || "Start the path with /." })} />
        </FormField>
      )}
      <ProblemAlert problem={placed?.alert ?? null} fields={[]} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">Cancel</Button>
        </DialogClose>
        <Button type="submit" pending={form.formState.isSubmitting}>
          Create app
        </Button>
      </DialogFooter>
    </form>
  );
}

/**
 * "New app": name, runtime (installed ones), start command, build command and health path; opens the app's versions.
 * onCreated (inline create, e.g. the host form): the app is created on the surrounding instance (no "Runs on") and
 * handed over instead of opening it.
 */
export function NewAppDialog({ open, onOpenChange, onCreated }: { open: boolean; onOpenChange: (open: boolean) => void; onCreated?: (a: App) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title="New app"
        description="An app runs as its own user in a sandbox. After creating it, upload its folder and add a host of kind App to serve it."
      >
        {open && (
          <RunsOnBody create={!onCreated}>
            <NewAppForm onDone={() => onOpenChange(false)} onCreated={onCreated} />
          </RunsOnBody>
        )}
      </DialogContent>
    </Dialog>
  );
}
