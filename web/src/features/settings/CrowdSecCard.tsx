import { TriangleAlert } from "lucide-react";
import { useEffect, useId, useState } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { Skeleton } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { formatDateTime } from "../../lib/format";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { insecureTransport, saveCrowdSecSettings, useCrowdSecSettings, useCrowdSecStatus, useSyncCrowdSec, type CrowdSecSettings, type CrowdSecStatus } from "./crowdsec";
import { CrowdSecDecisionsDialog } from "./CrowdSecDecisionsDialog";

const origins = ["crowdsec", "cscli", "CAPI", "lists", "console"];

type Values = {
  enabled: boolean;
  lapi_url: string;
  poll_seconds: number;
  origins: string[];
  /** keep = send nothing, replace = send the key, remove = send "" */
  key_action: "keep" | "replace" | "remove";
  key: string;
};

const toValues = (s: CrowdSecSettings): Values => ({
  enabled: s.enabled,
  lapi_url: s.lapi_url,
  poll_seconds: s.poll_seconds,
  origins: s.origins ?? [],
  key_action: "keep",
  key: "",
});

const skipText: Record<string, string> = {
  unsupported_type: "not a ban",
  unsupported_scope: "not an address or range",
  invalid_value: "invalid value",
  range_too_large: "range too large",
  protected: "protected address",
  limit: "limit reached",
};

function StatusLine({ s }: { s: CrowdSecStatus }) {
  const tone = s.state === "ok" ? "ok" : s.state === "failing" ? "danger" : "neutral";
  const skipped = Object.entries(s.skipped ?? {}).filter(([, n]) => n > 0);
  return (
    <div className="space-y-1 text-sm">
      <p className="flex flex-wrap items-center gap-2">
        <Badge tone={tone} dot>
          {s.state}
        </Badge>
        <span>
          {s.addresses.toLocaleString()} address{s.addresses === 1 ? "" : "es"} blocked from {s.decisions.toLocaleString()} decision{s.decisions === 1 ? "" : "s"}
        </span>
        <span className="text-muted">{s.last_success_at ? `last success ${formatDateTime(s.last_success_at)}` : "no successful sync yet"}</span>
      </p>
      {s.last_error && <p className="text-danger">Last sync failed: {s.last_error}. The current blocks stay.</p>}
      {skipped.length > 0 && (
        <p className="text-[13px] text-muted">Skipped: {skipped.map(([k, n]) => `${n} ${skipText[k] ?? k}`).join(", ")}</p>
      )}
    </div>
  );
}

function CrowdSecForm({ saved, readOnly }: { saved: CrowdSecSettings; readOnly: boolean }) {
  const id = useId();
  const can = useCan();
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved), pending);
  const server = problem ? fieldErrors(problem) : {};
  const errors = form.formState.errors;
  const keyAction = useWatch({ control: form.control, name: "key_action" });
  const enabled = useWatch({ control: form.control, name: "enabled" });
  const status = useCrowdSecStatus(saved.enabled);
  const sync = useSyncCrowdSec();
  const lapiUrl = useWatch({ control: form.control, name: "lapi_url" });
  const warn = insecureTransport(lapiUrl);
  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const res = await saveCrowdSecSettings({
        enabled: v.enabled,
        lapi_url: v.lapi_url.trim(),
        poll_seconds: v.poll_seconds,
        origins: v.origins,
        key: v.key_action === "replace" ? v.key : v.key_action === "remove" ? "" : undefined,
      });
      // Drop the key from the form state right after the request.
      form.reset(toValues(res));
      toast({ title: "CrowdSec settings saved" });
    } catch (e) {
      setProblem(toProblem(e));
      form.setValue("key", "");
    } finally {
      setPending(false);
    }
  });
  return (
    <div className="space-y-5">
      {saved.enabled && <QueryState query={status} loading={<Skeleton className="h-10" />}>{(s) => <StatusLine s={s} />}</QueryState>}
      {saved.enabled && (
        <div className="flex flex-wrap gap-2">
          {can("scanner:write", "*") && (
            <Button
              variant="secondary"
              pending={sync.isPending}
              onClick={() => sync.mutate(undefined, { onSuccess: () => toast({ title: "Sync started" }) })}
            >
              Sync now
            </Button>
          )}
          <CrowdSecDecisionsDialog />
        </div>
      )}
      <ProblemAlert problem={sync.error ? toProblem(sync.error) : null} />
      <form noValidate onSubmit={submit} className="space-y-5">
        {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
        <fieldset disabled={readOnly} className="min-w-0 space-y-5">
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <label htmlFor={`${id}-enabled`} className="text-sm font-medium">
                Block addresses from CrowdSec
              </label>
              <p className="mt-0.5 text-[13px] text-muted">npme pulls ban decisions from the Local API and closes the connection of those addresses, like the scanner blocker.</p>
            </div>
            <Controller
              control={form.control}
              name="enabled"
              render={({ field }) => <Switch id={`${id}-enabled`} checked={field.value} onCheckedChange={field.onChange} disabled={readOnly} className="mt-0.5" />}
            />
          </div>
          <div className="grid gap-5 sm:grid-cols-2">
            <FormField label="Local API URL" error={errors.lapi_url?.message ?? server.lapi_url} help="For example http://crowdsec:8080">
              <Input mono autoComplete="off" {...form.register("lapi_url")} />
            </FormField>
            <FormField label="Seconds between syncs" error={errors.poll_seconds?.message ?? server.poll_seconds} help="10 to 300.">
              <Input
                type="number"
                inputMode="numeric"
                min={10}
                max={300}
                className="sm:max-w-32"
                {...form.register("poll_seconds", {
                  valueAsNumber: true,
                  validate: (v) => (Number.isInteger(v) && v >= 10 && v <= 300) || "Enter a number from 10 to 300.",
                })}
              />
            </FormField>
          </div>
          <div>
            <p className="mb-1.5 text-sm font-medium">Bouncer key</p>
            {keyAction === "replace" ? (
              <div className="flex max-w-md gap-2">
                <Input
                  type="password"
                  autoComplete="new-password"
                  aria-label="New bouncer key"
                  autoFocus
                  {...form.register("key", { validate: (v) => v !== "" || form.getValues("key_action") !== "replace" || "Enter the key." })}
                />
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => {
                    form.setValue("key_action", "keep", { shouldDirty: true });
                    form.setValue("key", "");
                  }}
                >
                  Cancel
                </Button>
              </div>
            ) : keyAction === "remove" ? (
              <div className="flex items-center gap-2 text-sm">
                <span>The key will be removed.</span>
                <Button type="button" variant="ghost" size="sm" onClick={() => form.setValue("key_action", "keep", { shouldDirty: true })}>
                  Undo
                </Button>
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <span className="text-muted">{saved.key_set ? "set" : "not set"}</span>
                <Button type="button" variant="secondary" size="sm" onClick={() => form.setValue("key_action", "replace", { shouldDirty: true })}>
                  {saved.key_set ? "Replace" : "Set"}
                </Button>
                {saved.key_set && (
                  <Button type="button" variant="secondary" size="sm" onClick={() => form.setValue("key_action", "remove", { shouldDirty: true })}>
                    Remove
                  </Button>
                )}
              </div>
            )}
            {errors.key?.message && <p className="mt-1.5 text-[13px] text-danger">{errors.key.message}</p>}
            <p className="mt-1.5 text-[13px] text-muted">From <span className="font-mono">cscli bouncers add npme</span>. Never shown again after saving.</p>
          </div>
          <fieldset>
            <legend className="mb-1.5 text-sm font-medium">Decision origins</legend>
            <Controller
              control={form.control}
              name="origins"
              render={({ field }) => (
                <div className="flex flex-wrap gap-x-5 gap-y-2">
                  {origins.map((o) => (
                    <div key={o} className="flex items-center gap-2">
                      <Checkbox
                        id={`${id}-o-${o}`}
                        checked={field.value.includes(o)}
                        onCheckedChange={(c) => field.onChange(c === true ? [...field.value, o] : field.value.filter((x) => x !== o))}
                      />
                      <label htmlFor={`${id}-o-${o}`} className="text-sm">
                        {o}
                      </label>
                    </div>
                  ))}
                </div>
              )}
            />
            <p className="mt-1.5 text-[13px] text-muted">None ticked = all origins.</p>
          </fieldset>
        </fieldset>
        {warn && (
          <p role="status" className="flex gap-2 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
            <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
            The Local API address uses http with a public host name or address: the bouncer key crosses the network in plain text. Use https or a private network.
          </p>
        )}
        {enabled && !saved.enabled && <p className="text-[13px] text-muted">Saving checks the Local API with the key before CrowdSec turns on.</p>}
        <ProblemAlert problem={problem} fields={["lapi_url", "poll_seconds"]} />
        {readOnly ? (
          <p className="text-[13px] text-muted">You can see these settings, but changing them needs the settings:write permission.</p>
        ) : (
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" pending={pending} disabled={!form.formState.isDirty}>
              Save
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
    </div>
  );
}

/** Settings card "CrowdSec" (anchor #crowdsec). */
export function CrowdSecCard() {
  const can = useCan();
  const allowed = can("logs:read", "*");
  const settings = useCrowdSecSettings(allowed);
  // The page loads lazily, so the browser's own anchor jump has nothing to jump to yet.
  useEffect(() => {
    if (allowed && window.location.hash === "#crowdsec") document.getElementById("crowdsec")?.scrollIntoView();
  }, [allowed]);
  if (!allowed) return null;
  return (
    <Card id="crowdsec" className="scroll-mt-20">
      <CardHeader
        title="CrowdSec"
        description="Close the connection of addresses that CrowdSec bans. npme only reads decisions from the Local API; it does not report anything."
      />
      <CardContent>
        <QueryState query={settings} loading={<Skeleton className="h-40" />}>
          {(s) => <CrowdSecForm saved={s} readOnly={!can("settings:write", "*")} />}
        </QueryState>
      </CardContent>
    </Card>
  );
}
