import { useState } from "react";
import { useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../api/client";
import { qk } from "../../api/keys";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Select } from "../../components/ui/select";
import { Skeleton } from "../../components/ui/skeleton";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { FleetSettings, type ApplySpec, type SettingField } from "../fleet/FleetSettings";
import { useInstance } from "../fleet/instance";
import { saveBlockResponses, useBlockResponses } from "./api";
import { ResponseEditor } from "./ResponseEditor";
import { byName, inUseText, responseBody, responseText, responseValues, statusError, type ResponseSettings, type ResponseValues } from "./responses";

type Values = { mode: "own" | "fleet"; blocked: ResponseValues; limited: ResponseValues };

const toValues = (s: ResponseSettings): Values => ({
  mode: s.mode,
  blocked: responseValues(s.blocked, false, false),
  limited: responseValues(s.limited, true, false),
});

/** The form of one instance: where the answers come from, both answers, Save. */
function ResponsesForm({ saved, canWrite }: { saved: ResponseSettings; canWrite: boolean }) {
  const inst = useInstance();
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  const v = useWatch({ control: form.control }) as Values;
  const setV = (x: Values) => {
    form.setValue("mode", x.mode, { shouldDirty: true });
    form.setValue("blocked", x.blocked, { shouldDirty: true });
    form.setValue("limited", x.limited, { shouldDirty: true });
  };
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  // The settings have no updated_at; their values are the version.
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved), pending);
  const dirty = JSON.stringify(v) !== JSON.stringify(form.formState.defaultValues);
  const usesFleet = v.mode === "fleet" && saved.fleet;
  const invalid =
    !usesFleet &&
    (statusError(v.blocked, false) || statusError(v.limited, true) || (v.blocked.kind === "site" && !v.blocked.site_id) || (v.limited.kind === "site" && !v.limited.site_id));
  const errs = problem ? fieldErrors(problem) : {};
  const save = async () => {
    setProblem(null);
    setPending(true);
    try {
      await saveBlockResponses(inst, { mode: v.mode, blocked: responseBody(v.blocked)!, limited: responseBody(v.limited)! });
      form.reset(v);
      toast({ title: "Answers saved", description: "nginx reloads with the new answers." });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  };
  return (
    <form
      noValidate
      className="space-y-5"
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      {guard.stale && <StaleNote what="answers" onReload={guard.reload} />}
      {saved.fleet && (
        <div className="space-y-3 rounded-lg border border-line bg-raised/50 px-3.5 py-3 text-[13px]">
          <p className="flex flex-wrap items-center gap-2">
            <Badge tone="accent">Fleet default of {saved.controller || "the controller"}</Badge>
            <span className="text-muted">
              Blocked: {responseText(saved.fleet.blocked)} · Limited: {responseText(saved.fleet.limited)}
            </span>
          </p>
          <FormField label="This instance uses" className="max-w-96">
            <Select
              value={v.mode}
              onValueChange={(m) => setV({ ...v, mode: m as Values["mode"] })}
              options={[
                { value: "fleet", label: "The fleet default", description: "Follows the controller's answers. A site is found by its name on this instance." },
                { value: "own", label: "Its own answers", description: "The answers below." },
              ]}
              disabled={!canWrite}
            />
          </FormField>
        </div>
      )}
      <InUse saved={saved} />
      <fieldset disabled={!canWrite || Boolean(usesFleet)} className="grid min-w-0 gap-6 lg:grid-cols-2">
        <section className="space-y-3">
          <div>
            <h3 className="text-sm font-medium">When an address is blocked</h3>
            <p className="text-[13px] text-muted">Scanner and CrowdSec blocks, blocked ranges and user agents, on every host without its own answer (not the admin host; captcha decisions show the captcha).</p>
          </div>
          <ResponseEditor value={v.blocked} onChange={(b) => setV({ ...v, blocked: b })} limited={false} disabled={!canWrite || Boolean(usesFleet)} siteError={errs["blocked.site_id"] ?? errs["blocked.site_name"]} />
        </section>
        <section className="space-y-3">
          <div>
            <h3 className="text-sm font-medium">When a visitor is rate-limited</h3>
            <p className="text-[13px] text-muted">Requests the DoS limits refuse (Rules → DoS limits), on every host without its own answer.</p>
          </div>
          <ResponseEditor value={v.limited} onChange={(l) => setV({ ...v, limited: l })} limited disabled={!canWrite || Boolean(usesFleet)} siteError={errs["limited.site_id"] ?? errs["limited.site_name"]} />
        </section>
      </fieldset>
      <ProblemAlert problem={problem} />
      {canWrite ? (
        <div className="flex flex-wrap items-center justify-end gap-2">
          {dirty && (
            <Button variant="ghost" onClick={() => form.reset()} disabled={pending}>
              Discard changes
            </Button>
          )}
          <Button type="submit" pending={pending} disabled={!dirty || Boolean(invalid)}>
            Save answers
          </Button>
        </div>
      ) : (
        <p className="text-[13px] text-muted">Changing the answers needs the settings:write permission.</p>
      )}
    </form>
  );
}

/** What this instance answers now, with the fallback note of a missing site. */
function InUse({ saved }: { saved: ResponseSettings }) {
  return (
    <div role="note" className="flex flex-wrap gap-x-6 gap-y-1 text-[13px]">
      <span>
        <span className="text-muted">Blocked now: </span>
        {inUseText(saved, false)}
      </span>
      <span>
        <span className="text-muted">Limited now: </span>
        {inUseText(saved, true)}
      </span>
      {(saved.blocked_fallback || saved.limited_fallback) && (
        <span className="basis-full text-warn">The chosen site does not exist on this instance, so it answers with npme's page. Create a site of that name here, or choose its own answers.</span>
      )}
    </div>
  );
}

function ResponsesBody() {
  const can = useCan();
  const q = useBlockResponses(can("logs:read", "*"));
  return (
    <QueryState query={q} loading={<Skeleton className="h-60" />}>
      {(s) => <ResponsesForm saved={s} canWrite={can("settings:write", "*")} />}
    </QueryState>
  );
}

const fleetFields: SettingField<ResponseSettings>[] = [
  { label: "Answers from", text: (s) => (s.source === "fleet" ? `Fleet default (${s.controller || "controller"})` : "Own answers") },
  { label: "When an address is blocked", text: (s) => inUseText(s, false), shared: true },
  { label: "When a visitor is rate-limited", text: (s) => inUseText(s, true), shared: true },
];

const fleetApply: ApplySpec<ResponseSettings> = {
  scope: "settings:write",
  // Sites go by name: the target uses its site of the same name (422 when it has none).
  put: (inst, target, source) => saveBlockResponses(inst, { mode: target.mode, blocked: byName(source.blocked), limited: byName(source.limited) }),
};

/** Rules → Responses: what nginx answers blocked addresses and limited requests; under All every instance. */
export function ResponsesTab() {
  return (
    <Card>
      <CardHeader
        title="Responses"
        description="What a blocked address or a rate-limited visitor gets. Hosts can choose their own answer (host form → Responses). A controller shares its answers with the fleet as the default. Saved changes reload nginx and are recorded in the audit log."
      />
      <CardContent>
        <FleetSettings op="get-block-responses" queryKey={qk.blockResponses} what="answers" fields={fleetFields} apply={fleetApply}>
          <ResponsesBody />
        </FleetSettings>
      </CardContent>
    </Card>
  );
}
