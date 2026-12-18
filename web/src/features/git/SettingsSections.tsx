import { Plus, Trash2 } from "lucide-react";
import { Controller, useFieldArray, useWatch, type UseFormReturn } from "react-hook-form";
import { FormField } from "../../components/FormField";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { Textarea } from "../../components/ui/textarea";
import type { Plan, TargetKind } from "./api";
import { DetectionTable } from "./DetectionTable";
import type { SettingsValues } from "./model";

function SwitchRow({ form, name, label, help, disabled }: { form: UseFormReturn<SettingsValues>; name: "autoDeploy" | "autoInstallRuntime" | "applyStartCommand" | "webhook" | "previewsEnabled" | "submodules" | "lfs"; label: string; help: string; disabled?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-4 py-2">
      <div className="min-w-0">
        <p className="text-sm font-medium">{label}</p>
        <p className="text-[13px] text-muted">{help}</p>
      </div>
      <Controller control={form.control} name={name} render={({ field }) => <Switch checked={field.value} onCheckedChange={field.onChange} disabled={disabled} aria-label={label} />} />
    </div>
  );
}

function EnvRowFields({ form, index: i, onRemove, disabled }: { form: UseFormReturn<SettingsValues>; index: number; onRemove: () => void; disabled?: boolean }) {
  const secret = useWatch({ control: form.control, name: `buildEnv.${i}.secret` });
  const stored = useWatch({ control: form.control, name: `buildEnv.${i}.stored` });
  return (
    <div className="grid gap-2 sm:grid-cols-[minmax(0,12rem)_minmax(0,1fr)_auto_auto_auto] sm:items-center">
      <Input mono aria-label="Name" placeholder="NAME" autoComplete="off" spellCheck={false} disabled={disabled} {...form.register(`buildEnv.${i}.name`)} />
      <Input
        mono
        aria-label="Value"
        type={secret ? "password" : "text"}
        autoComplete="off"
        placeholder={secret && stored ? "Stored — leave empty to keep" : "value"}
        disabled={disabled}
        {...form.register(`buildEnv.${i}.value`)}
      />
      <label className="flex items-center gap-1.5 text-sm">
        <Controller control={form.control} name={`buildEnv.${i}.secret`} render={({ field }) => <Checkbox checked={field.value} onCheckedChange={(c) => field.onChange(c === true)} disabled={disabled} />} />
        Secret
      </label>
      <label className="flex items-center gap-1.5 text-sm">
        <Controller control={form.control} name={`buildEnv.${i}.preview`} render={({ field }) => <Checkbox checked={field.value} onCheckedChange={(c) => field.onChange(c === true)} disabled={disabled} />} />
        Previews
      </label>
      <Button type="button" variant="ghost" size="icon" className="text-danger" aria-label="Remove variable" onClick={onRemove} disabled={disabled}>
        <Trash2 aria-hidden />
      </Button>
    </div>
  );
}

function BuildEnv({ form, disabled }: { form: UseFormReturn<SettingsValues>; disabled?: boolean }) {
  const rows = useFieldArray({ control: form.control, name: "buildEnv" });
  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">Build environment</p>
      <p className="text-[13px] text-muted">Variables the build commands can read, for example PUBLIC_API_URL. Secret values are never shown again after saving.</p>
      {rows.fields.map((f, i) => (
        <EnvRowFields key={f.id} form={form} index={i} onRemove={() => rows.remove(i)} disabled={disabled} />
      ))}
      <Button type="button" variant="secondary" size="sm" disabled={disabled} onClick={() => rows.append({ name: "", value: "", secret: false, preview: false, stored: false })}>
        <Plus aria-hidden />
        Add variable
      </Button>
    </div>
  );
}

/** Branch, detected build plan with overrides, build environment and deploy options. */
export function BuildSection({ form, kind, plan, branches, disabled }: { form: UseFormReturn<SettingsValues>; kind: TargetKind; plan: Plan | null; branches: string[]; disabled?: boolean }) {
  const branch = useWatch({ control: form.control, name: "branch" });
  const options = [...new Set([...branches, branch].filter(Boolean))].map((b) => ({ value: b, label: b }));
  return (
    <div className="space-y-4">
      <FormField label="Production branch" help="This branch is built and goes live.">
        {branches.length > 0 ? (
          <Select value={branch} onValueChange={(v) => form.setValue("branch", v, { shouldDirty: true })} options={options} disabled={disabled} />
        ) : (
          <Input mono disabled={disabled} {...form.register("branch")} />
        )}
      </FormField>
      <div className="space-y-1.5">
        <p className="text-sm font-medium">What npme found</p>
        <DetectionTable form={form} plan={plan} kind={kind} disabled={disabled} />
        <p className="text-[13px] text-muted">The detected values are used unless you override them. An empty override means “none”.</p>
      </div>
      {kind === "site" && <BuildEnv form={form} disabled={disabled} />}
      <div className="divide-y divide-line">
        <SwitchRow form={form} name="autoDeploy" label="Deploy automatically" help="A successful build of the production branch goes live at once. Off: the version is stored and you activate it." disabled={disabled} />
        <SwitchRow form={form} name="autoInstallRuntime" label="Install the Node.js version the repository asks for" help="npme downloads it when no installed version matches." disabled={disabled} />
        <SwitchRow form={form} name="submodules" label="Fetch submodules" help="Submodules listed in .gitmodules are fetched at their commit (at most 50, 3 levels deep). Off: they are left out." disabled={disabled} />
        <SwitchRow form={form} name="lfs" label="Fetch Git LFS files" help="Files stored with Git LFS are downloaded in place of their pointer files. Off: the pointer files are deployed." disabled={disabled} />
        {kind === "app" && (
          <SwitchRow form={form} name="applyStartCommand" label="Use the start command for the app" help="Writes the detected (or overridden) start command into the app's settings." disabled={disabled} />
        )}
      </div>
    </div>
  );
}

/** Polling interval and webhook. */
export function TriggersSection({ form, disabled }: { form: UseFormReturn<SettingsValues>; disabled?: boolean }) {
  return (
    <div className="space-y-4">
      <FormField label="Check for new commits every (seconds)" help="30–86400. 0 = never poll: use the webhook or start builds by hand. 120 works without a public address.">
        <Input type="number" min={0} max={86400} disabled={disabled} {...form.register("pollSeconds")} />
      </FormField>
      <SwitchRow form={form} name="webhook" label="Build on push (webhook)" help="Builds start at once when you push. Needs a host with a deploy endpoint. npme shows the URL and the secret after saving." disabled={disabled} />
    </div>
  );
}

/** Preview builds of other branches. */
export function PreviewsSection({ form, kind, disabled }: { form: UseFormReturn<SettingsValues>; kind: TargetKind; disabled?: boolean }) {
  const on = useWatch({ control: form.control, name: "previewsEnabled" });
  return (
    <div className="space-y-4">
      <SwitchRow form={form} name="previewsEnabled" label="Preview versions of other branches" help="Every matching branch gets its own version under its own address, for example feature-x.preview.example.com." disabled={disabled} />
      {on && (
        <>
          <FormField label="Branches" help="One pattern per line. * matches any characters. The production branch is never a preview.">
            <Textarea mono rows={3} disabled={disabled} {...form.register("previewBranches")} />
          </FormField>
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField label="Most previews at once" help={kind === "site" ? "1–50." : "1–5."}>
              <Input type="number" min={1} disabled={disabled} {...form.register("previewMax")} />
            </FormField>
            <FormField label="Delete a preview after (days without a commit)" help="1–365.">
              <Input type="number" min={1} max={365} disabled={disabled} {...form.register("previewTtl")} />
            </FormField>
          </div>
        </>
      )}
    </div>
  );
}
