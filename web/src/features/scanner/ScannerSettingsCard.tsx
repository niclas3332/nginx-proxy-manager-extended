import { ChevronRight, TriangleAlert } from "lucide-react";
import { useId, useState } from "react";
import { Controller, useForm, useWatch, type Control } from "react-hook-form";
import type { Problem } from "../../api/client";
import { CodeBlock } from "../../components/CodeBlock";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Skeleton } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { Textarea } from "../../components/ui/textarea";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { useInstance } from "../fleet/instance";
import { saveScannerSettings, useScannerSettings, type ScannerSettings, type ScannerSettingsInput } from "./api";
import { parsePatternLines } from "./patterns";

type Values = {
  enabled: boolean;
  threshold: number;
  window_minutes: number;
  block_minutes: number;
  escalate: boolean;
  not_found_threshold: number;
  never_block_private: boolean;
  /** ipv6_prefix_block "64" */
  ipv6_64: boolean;
  /** One address or CIDR per line. */
  allow: string;
  builtin_patterns: boolean;
  /** One pattern per line. */
  custom: string;
};

type SwitchName = "enabled" | "escalate" | "never_block_private" | "ipv6_64" | "builtin_patterns";

const toValues = (s: ScannerSettings): Values => ({
  enabled: s.enabled,
  threshold: s.threshold,
  window_minutes: s.window_minutes,
  block_minutes: s.block_minutes,
  escalate: s.escalate,
  not_found_threshold: s.not_found_threshold,
  never_block_private: s.never_block_private,
  ipv6_64: s.ipv6_prefix_block === "64",
  allow: (s.allow_cidrs ?? []).join("\n"),
  builtin_patterns: s.builtin_patterns,
  custom: (s.custom_patterns ?? []).join("\n"),
});

const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");

const toBody = (v: Values): ScannerSettingsInput => ({
  enabled: v.enabled,
  threshold: v.threshold,
  window_minutes: v.window_minutes,
  block_minutes: v.block_minutes,
  escalate: v.escalate,
  not_found_threshold: v.not_found_threshold,
  never_block_private: v.never_block_private,
  ipv6_prefix_block: v.ipv6_64 ? "64" : "off",
  allow_cidrs: lines(v.allow),
  builtin_patterns: v.builtin_patterns,
  custom_patterns: parsePatternLines(v.custom).patterns,
});

/** Fields whose server errors show at their inputs (the rest stays in the alert). */
const numberFields = ["threshold", "window_minutes", "block_minutes", "not_found_threshold"];
const listFieldName = /^(allow_cidrs|custom_patterns)(\.\d+)?$/;

function intIn(min: number, max: number, unit: string) {
  return (v: number) => (Number.isInteger(v) && v >= min && v <= max) || `Enter a whole number from ${min} to ${max.toLocaleString("en-GB")}${unit}.`;
}

/** First server error of a list field ("allow_cidrs.2"), naming the line and its value. */
function listError(errors: Record<string, string>, field: string, sent: string[]): string | undefined {
  for (const [k, msg] of Object.entries(errors)) {
    if (k === field) return msg;
    const m = new RegExp(`^${field}\\.(\\d+)$`).exec(k);
    if (m) {
      const i = Number(m[1]);
      return sent[i] !== undefined ? `${sent[i]}: ${msg}` : msg;
    }
  }
  return undefined;
}

function SwitchRow({ control, name, label, help }: { control: Control<Values>; name: SwitchName; label: string; help: string }) {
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
        render={({ field }) => (
          <Switch id={id} checked={field.value} onCheckedChange={field.onChange} aria-describedby={`${id}-help`} className="mt-0.5" />
        )}
      />
    </div>
  );
}

function SettingsForm({ saved, readOnly }: { saved: ScannerSettings; readOnly: boolean }) {
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [sent, setSent] = useState<ScannerSettingsInput | null>(null);
  const [pending, setPending] = useState(false);
  // The settings have no updated_at; their values are the version.
  const inst = useInstance();
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved), pending);
  const custom = useWatch({ control: form.control, name: "custom" });
  const parsed = parsePatternLines(custom);
  const serverErrors = problem ? fieldErrors(problem) : {};
  const errors = form.formState.errors;
  const allowError = listError(serverErrors, "allow_cidrs", sent?.allow_cidrs ?? []);
  const customServerError = listError(serverErrors, "custom_patterns", sent?.custom_patterns ?? []);
  // Field errors show at their inputs; when every one of them is placed, the alert only points there.
  const keys = Object.keys(serverErrors);
  const placed = keys.length > 0 && keys.every((k) => numberFields.includes(k) || listFieldName.test(k));
  const alert = problem && placed ? { status: problem.status, code: problem.code, detail: "Fix the fields marked in red, then save again." } : problem;

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    const body = toBody(v);
    setSent(body);
    try {
      await saveScannerSettings(body, inst);
      // The form shows what was sent (patterns lowercased, blank lines dropped); the refetched stored form (canonical
      // CIDRs) replaces it through the stale guard, as the form has no edits then.
      form.reset({ ...v, allow: lines(v.allow).join("\n"), custom: parsePatternLines(v.custom).patterns.join("\n") });
      toast({ title: "Scanner settings saved" });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  const num = { valueAsNumber: true } as const;
  const builtin = saved.builtin ?? [];
  return (
    <form noValidate onSubmit={submit} className="space-y-5">
      {saved.stored_invalid && (
        <div role="alert" className="flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
          <div>
            <p className="font-medium">Stored settings were unreadable. The scanner blocker is off.</p>
            <p className="mt-0.5 text-[13px] text-muted">The form shows the defaults with the blocker switched off. Check them, switch it on and save.</p>
          </div>
        </div>
      )}
      {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
      <fieldset disabled={readOnly} className="min-w-0 space-y-5">
        <SwitchRow
          control={form.control}
          name="enabled"
          label="Block scanners automatically"
          help="An address whose requests for scanner paths are answered with 401, 403 or 404 often enough within the window is blocked on all hosts except the admin host."
        />
        <div className="grid gap-5 sm:grid-cols-2">
          <FormField label="Threshold" required error={errors.threshold?.message ?? serverErrors.threshold} help="Pattern hits in the window that block an address (1 to 1,000).">
            <Input type="number" inputMode="numeric" min={1} max={1000} className="sm:max-w-40" {...form.register("threshold", { ...num, validate: intIn(1, 1000, "") })} />
          </FormField>
          <FormField label="Window" required error={errors.window_minutes?.message ?? serverErrors.window_minutes} help="Minutes (1 to 60).">
            <Input type="number" inputMode="numeric" min={1} max={60} className="sm:max-w-40" {...form.register("window_minutes", { ...num, validate: intIn(1, 60, " minutes") })} />
          </FormField>
          <FormField
            label="Block duration"
            required
            error={errors.block_minutes?.message ?? serverErrors.block_minutes}
            help="Minutes (1 to 43,200 = 30 days); 1440 is 24 hours."
          >
            <Input
              type="number"
              inputMode="numeric"
              min={1}
              max={43200}
              className="sm:max-w-40"
              {...form.register("block_minutes", { ...num, validate: intIn(1, 43200, " minutes") })}
            />
          </FormField>
          <FormField
            label="404 threshold"
            required
            error={errors.not_found_threshold?.message ?? serverErrors.not_found_threshold}
            help="404 responses of any path in the window that also block an address: 0 = off, else 20 to 10,000."
          >
            <Input
              type="number"
              inputMode="numeric"
              min={0}
              max={10000}
              className="sm:max-w-40"
              {...form.register("not_found_threshold", {
                ...num,
                validate: (v) => (Number.isInteger(v) && (v === 0 || (v >= 20 && v <= 10000))) || "Enter 0 (off) or a whole number from 20 to 10,000.",
              })}
            />
          </FormField>
        </div>
        <SwitchRow control={form.control} name="escalate" label="Longer blocks for repeat offenders" help="Repeat offenders are blocked twice as long each time, up to 30 days." />
        <SwitchRow
          control={form.control}
          name="ipv6_64"
          label="Block the whole IPv6 /64"
          help="An automatic block of an IPv6 address blocks its /64 network, because one client usually owns a whole /64 and can change its address in it at will. If the /64 contains a never-blocked address, only the address is blocked. Each such block reloads nginx, at most once a minute, so it can take up to about a minute to take effect; a reload ends open WebSockets after 30 seconds."
        />
        <SwitchRow
          control={form.control}
          name="never_block_private"
          label="Never block private addresses"
          help="Addresses of your own networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, link-local, IPv6 ULA and 100.64.0.0/10 for CGNAT and Tailscale) are never blocked. Turn this off only when npme sees the real client addresses: while it is off, your own devices can be blocked, and if every visitor reaches npme from the same private address (Docker Desktop, Docker's userland proxy, a proxy in front without a proxy profile), one scanner blocks everyone. The admin host stays reachable to unblock."
        />
        <FormField
          label="Allow list"
          error={allowError}
          help="Addresses and CIDRs that are never blocked, one per line (at most 100), for example 198.51.100.0/24."
        >
          <Textarea mono rows={3} placeholder="198.51.100.0/24" {...form.register("allow")} />
        </FormField>
        <div className="space-y-2">
          <SwitchRow
            control={form.control}
            name="builtin_patterns"
            label="Built-in patterns"
            help={`${builtin.length} paths that scanners ask for, like /.env, /.git/config and /wp-login.php.`}
          />
          <details className="group">
            <summary className="inline-flex cursor-pointer items-center gap-1 text-[13px] font-medium text-accent hover:underline">
              <ChevronRight className="size-3.5 transition-transform group-open:rotate-90" aria-hidden />
              Show the built-in patterns
            </summary>
            <CodeBlock text={builtin.join("\n")} className="mt-2" />
          </details>
        </div>
        <FormField
          label="Own patterns"
          error={
            parsed.errors.length > 0
              ? parsed.errors.map((e) => `Line ${e.line}: ${e.message}`).join("; ")
              : parsed.patterns.length > 100
                ? "Use at most 100 patterns."
                : customServerError
          }
          help="One per line, at most 100. /a matches the path exactly, /a* paths that start with /a, *a paths that end with a, *a* paths that contain a. Only requests answered with 401, 403 or 404 count."
        >
          <Textarea
            mono
            rows={4}
            placeholder="/backup.zip"
            {...form.register("custom", {
              validate: (v) => {
                const p = parsePatternLines(v);
                return (p.errors.length === 0 && p.patterns.length <= 100) || "Fix the patterns.";
              },
            })}
          />
        </FormField>
        <p className="text-[13px] text-muted">Trusted proxy addresses and loopback are never blocked. Blocks do not apply to the admin host.</p>
      </fieldset>
      <ProblemAlert problem={alert} fields={[...numberFields, ...keys.filter((k) => listFieldName.test(k))]} />
      {readOnly ? (
        <p className="text-[13px] text-muted">You can see these settings, but changing them needs the settings:write permission.</p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" pending={pending} disabled={!form.formState.isDirty && !saved.stored_invalid}>
            Save scanner settings
          </Button>
          {form.formState.isDirty && (
            <Button
              variant="ghost"
              onClick={() => {
                form.reset();
                setProblem(null);
              }}
              disabled={pending}
            >
              Discard changes
            </Button>
          )}
        </div>
      )}
    </form>
  );
}

/** Scanner blocker on the Settings page: when an address is blocked and which addresses never are. */
export function ScannerSettingsCard() {
  const can = useCan();
  const settings = useScannerSettings();
  return (
    <Card>
      <CardHeader
        title="Scanner blocker"
        description="Blocks addresses that probe for weak spots. Blocked addresses are on the Blocked IPs page. Saved changes are recorded in the audit log."
      />
      <CardContent>
        <QueryState query={settings} loading={<Skeleton className="h-64" />}>
          {(s) => <SettingsForm saved={s} readOnly={!can("settings:write", "*")} />}
        </QueryState>
      </CardContent>
    </Card>
  );
}
