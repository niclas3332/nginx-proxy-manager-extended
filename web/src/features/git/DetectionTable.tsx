import { Controller, useWatch, type UseFormReturn } from "react-hook-form";
import { Input } from "../../components/ui/input";
import { Switch } from "../../components/ui/switch";
import { overrideFields, planValue, type OverrideField, type SettingsValues } from "./model";
import type { Plan, TargetKind } from "./api";

const labels: Record<OverrideField, string> = {
  root_dir: "Project folder",
  framework: "Framework",
  package_manager: "Package manager",
  package_manager_version: "Package manager version",
  node_version: "Node.js",
  install_command: "Install command",
  build_command: "Build command",
  output_dir: "Output folder",
  start_command: "Start command",
};

/** Detected fields that matter per target: sites publish the output folder, apps run the start command. */
function fieldsOf(kind: TargetKind): OverrideField[] {
  return overrideFields.filter((f) => (kind === "site" ? f !== "start_command" : f !== "output_dir"));
}

/**
 * What npme found in the repository, one row per field. “Override” replaces the detected value with your own;
 * an empty override means “none” (for example no build step).
 */
export function DetectionTable({ form, plan, kind, disabled }: { form: UseFormReturn<SettingsValues>; plan: Plan | null; kind: TargetKind; disabled?: boolean }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-line">
      <table className="w-full text-sm">
        <thead className="border-b border-line bg-raised/50 text-left text-xs text-muted">
          <tr>
            <th className="px-3 py-2 font-medium">Setting</th>
            <th className="px-3 py-2 font-medium">Detected</th>
            <th className="px-3 py-2 font-medium">Override</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {fieldsOf(kind).map((f) => (
            <Row key={f} form={form} field={f} detected={plan ? planValue(plan, f) : null} disabled={disabled} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Row({ form, field, detected, disabled }: { form: UseFormReturn<SettingsValues>; field: OverrideField; detected: string | null; disabled?: boolean }) {
  const on = useWatch({ control: form.control, name: `on.${field}` });
  return (
    <tr>
      <td className="px-3 py-2 align-top whitespace-nowrap">{labels[field]}</td>
      <td className="px-3 py-2 align-top font-mono text-[13px] break-all text-muted">{detected === null ? "–" : detected === "" ? "none" : detected}</td>
      <td className="px-3 py-2 align-top">
        <div className="flex items-center gap-2">
          <Controller
            control={form.control}
            name={`on.${field}`}
            render={({ field: f }) => <Switch checked={!!f.value} onCheckedChange={f.onChange} disabled={disabled} aria-label={`Override ${labels[field]}`} />}
          />
          {on && <Input mono disabled={disabled} aria-label={`${labels[field]} override`} placeholder="none" {...form.register(`vals.${field}`)} />}
        </div>
      </td>
    </tr>
  );
}
