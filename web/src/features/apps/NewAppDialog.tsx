import { useMemo, useState } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import { Link, useNavigate } from "react-router";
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
import { instancePath, useInstance, useListPath } from "../fleet/instance";
import { RunsOnBody } from "../fleet/listUtil";
import { nameRules } from "../sites/NewSiteDialog";
import { createApp, useRuntimes, type AppInput } from "./api";
import { runtimeLabel } from "./model";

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

function NewAppForm({ onDone }: { onDone: () => void }) {
  const navigate = useNavigate();
  const inst = useInstance();
  const listPath = useListPath();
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
      navigate(instancePath(inst, `/apps/${app.id}/versions`));
    } catch (e) {
      setProblem(toProblem(e));
    }
  });

  if (runtimes.isPending) return <SkeletonRows />;
  if (runtimes.isError) return <ProblemAlert problem={toProblem(runtimes.error)} />;
  if (installed.length === 0) {
    return (
      <div className="space-y-4">
        <p className="text-sm text-muted">An app needs an installed runtime. Install a Node.js or PHP version on the Runtimes tab first.</p>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="secondary">Cancel</Button>
          </DialogClose>
          <Button asChild onClick={onDone}>
            <Link to={listPath("/apps/runtimes")}>Open runtimes</Link>
          </Button>
        </DialogFooter>
      </div>
    );
  }

  return (
    <form noValidate onSubmit={save} className="space-y-5">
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

/** "New app": name, runtime (installed ones), start command, build command and health path; opens the app's versions. */
export function NewAppDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title="New app"
        description="An app runs as its own user in a sandbox. After creating it, upload its folder and add a host of kind App to serve it."
      >
        {open && (
          <RunsOnBody create>
            <NewAppForm onDone={() => onOpenChange(false)} />
          </RunsOnBody>
        )}
      </DialogContent>
    </Dialog>
  );
}
