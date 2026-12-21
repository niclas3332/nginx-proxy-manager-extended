import { qk } from "../../api/keys";
import { FormField } from "../../components/FormField";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Select } from "../../components/ui/select";
import { Skeleton } from "../../components/ui/skeleton";
import { useCan } from "../auth/useMe";
import { FfOwn, FieldNote, FleetSaveBar, FleetScope, FleetStale, useFleetForm, type FieldBinding, type OwnBinding } from "../fleet/FleetForm";
import { useFleetInstances } from "../fleet/lists";
import { useSites } from "../sites/api";
import { saveBlockResponses } from "./api";
import { ResponseEditor } from "./ResponseEditor";
import {
  BLOCKED_DEFAULT_STATUS,
  byName,
  inUseText,
  LIMITED_DEFAULT_STATUS,
  responseText,
  statusError,
  type ResponseBody,
  type ResponseKind,
  type ResponseSettings,
  type ResponseValues,
} from "./responses";

/** One answer in the form: its site by name (site IDs differ between instances; each instance uses its site of that name). */
type Answer = { kind: ResponseKind; status: string; body: "page" | "empty"; site: string };

type Mode = "own" | "fleet";

type Values = { mode: Mode; blocked: Answer; limited: Answer };

/** The form value of an answer, with the values that do not matter for its kind at their defaults (so they never differ). */
function answerOf(r: ResponseBody | undefined, limited: boolean): Answer {
  const status = String(limited ? LIMITED_DEFAULT_STATUS : BLOCKED_DEFAULT_STATUS);
  const kind: ResponseKind = r?.kind ?? (limited ? "status" : "close");
  if (kind === "status") return { kind, status: String(r?.status || status), body: r?.body === "empty" ? "empty" : "page", site: "" };
  if (kind === "site") return { kind, status: String(r?.status || status), body: "page", site: r?.site_name ?? "" };
  return { kind, status, body: "page", site: "" };
}

/** The REST body of an answer; a site goes by name. */
function answerBody(a: Answer): ResponseBody {
  if (a.kind === "site") return { kind: "site", status: Number(a.status), site_name: a.site };
  if (a.kind === "status") return { kind: "status", status: Number(a.status), body: a.body };
  return { kind: a.kind };
}

/** The answers an instance uses: the fleet default while it follows it, else its own. */
const toValues = (s: ResponseSettings): Values => {
  const src = s.source === "fleet" && s.fleet ? s.fleet : s;
  return { mode: s.mode, blocked: answerOf(src.blocked, false), limited: answerOf(src.limited, true) };
};

const asValues = (a: Answer, siteId: string): ResponseValues => ({ kind: a.kind, status: a.status, body: a.body, site_id: siteId });

const answerError = (limited: boolean) => (a: Answer) => statusError(asValues(a, ""), limited) ?? (a.kind === "site" && a.site === "" ? "Choose a site." : undefined);

const kindOptions = (limited: boolean) => [
  { value: "close", label: "Close the connection", description: limited ? "nginx answers 444: no answer at all." : "No answer at all (444). Scanners learn nothing." },
  { value: "status", label: "Status with a page", description: "npme's small page or an empty body." },
  { value: "site", label: "Static site", description: "One of your sites with the status you choose." },
];

/** One answer of the form: the editor, "— mixed —" while the instances differ, and the field's note. */
function AnswerField({ field, limited, disabled, multi }: { field: FieldBinding<Answer>; limited: boolean; disabled: boolean; multi: boolean }) {
  const sites = useSites(field.value?.kind === "site");
  const a = field.value;
  const idOf = (name: string) => (sites.data ?? []).find((s) => s.name === name)?.id ?? "";
  const nameOf = (id: string) => (sites.data ?? []).find((s) => s.id === id)?.name ?? "";
  const text = (x: Answer) => responseText(answerBody(x));
  return (
    <div className="space-y-1.5">
      {a === undefined ? (
        <FormField label="Answer">
          <Select
            value={undefined}
            placeholder="— mixed —"
            onValueChange={(k) => field.set(answerOf({ kind: k as ResponseKind }, limited))}
            options={kindOptions(limited)}
            disabled={disabled}
            className="sm:max-w-80"
          />
        </FormField>
      ) : (
        <ResponseEditor
          value={asValues(a, a.kind === "site" ? idOf(a.site) : "")}
          onChange={(v) => field.set({ kind: v.kind, status: v.status, body: v.body, site: v.kind === "site" ? nameOf(v.site_id) || (v.site_id === "" ? "" : a.site) : "" })}
          limited={limited}
          disabled={disabled}
          siteError={field.error}
        />
      )}
      {a?.kind === "site" && multi && (
        <p className="text-[13px] text-muted">Each instance answers with its own site of this name; an instance without one cannot save it.</p>
      )}
      <FieldNote field={field} format={text} />
    </div>
  );
}

/**
 * Rules → Responses: what nginx answers blocked addresses and limited requests, for the current instance or under All
 * for every instance at once. An instance that follows the fleet default is changed through the controller (its
 * source): the controller is saved first and the instance follows; its choice of fleet default or own answers stays
 * its own.
 */
function ResponsesForm() {
  const can = useCan();
  const canWrite = can("settings:write", "*");
  const fleet = useFleetInstances();
  const form = useFleetForm<ResponseSettings, Values>({
    op: "get-block-responses",
    queryKey: qk.blockResponses,
    what: "Answers",
    toValues,
    own: ["mode"],
    enabled: can("logs:read", "*"),
    validate: { blocked: answerError(false), limited: answerError(true) },
    write: async (ref, next, current, ctx) => {
      const before = toValues(current);
      const answersChanged = JSON.stringify([next.blocked, next.limited]) !== JSON.stringify([before.blocked, before.limited]);
      if (next.mode === "fleet" && current.fleet) {
        // The answers reach this instance through the fleet default of the controller (saved first).
        if (answersChanged && (ctx.failed.has("local") || !rowIds.has("local"))) {
          throw new Error(`follows the fleet default of ${current.controller || fleet.localName}; the answers were not saved there`);
        }
        if (current.mode !== "fleet") await saveBlockResponses(ref, { mode: "fleet", blocked: byName(current.blocked), limited: byName(current.limited) });
        return;
      }
      await saveBlockResponses(ref, { mode: "own", blocked: answerBody(next.blocked), limited: answerBody(next.limited) });
    },
  });
  const rowIds = new Set(form.rows.map((r) => r.id));
  const multi = form.scope.multi;
  const one = !multi ? form.rows[0] : undefined;
  const fleetOf = new Map(form.rows.map((r) => [r.id, r.body]));
  // The choice of fleet default or own answers exists only on instances a controller shares a default with.
  const modeAll = form.own("mode");
  const mode: OwnBinding<Mode> = { ...modeAll, items: modeAll.items.filter((i) => fleetOf.get(i.id)?.fleet) };
  const followers = form.rows.filter((r) => r.ref !== null && r.body.fleet && form.valueOn(r.id, "mode") === "fleet").map((r) => r.name);
  // One instance that follows the fleet default: its answers are the controller's.
  const locked = !canWrite || (one !== undefined && form.valueOn(one.id, "mode") === "fleet" && Boolean(one.body.fleet));
  const fallback = form.rows.filter((r) => r.body.blocked_fallback || r.body.limited_fallback).map((r) => r.name);
  return (
    <QueryState query={form.query} loading={<Skeleton className="h-60" />} isEmpty={() => false}>
      {() => (
        <form noValidate className="space-y-5" onSubmit={(e) => e.preventDefault()}>
          <FleetScope form={form}>
            {multi && followers.length > 0 && (
              <p className="text-muted">
                {followers.join(", ")} {followers.length === 1 ? "follows" : "follow"} {fleet.localName} (shared): the answers are saved on {fleet.localName} and
                reach {followers.length === 1 ? "it" : "them"} through the fleet default.
              </p>
            )}
          </FleetScope>
          <FleetStale form={form} what="answers" />
          {one?.body.fleet && (
            <p className="flex flex-wrap items-center gap-2 text-[13px]">
              <Badge tone="accent">Fleet default of {one.body.controller || "the controller"}</Badge>
              <span className="text-muted">
                Blocked: {responseText(one.body.fleet.blocked)} · Limited: {responseText(one.body.fleet.limited)}
              </span>
            </p>
          )}
          {mode.items.length > 0 && (
            <fieldset disabled={!canWrite} className="min-w-0 max-w-xl">
              <FfOwn
                own={mode}
                label={multi ? "Answers in use" : "This instance uses"}
                format={(m) => (m === "fleet" ? "the fleet default" : "its own answers")}
                help={multi ? "Fleet default: the instance follows the controller's answers (a site by its name on the instance)." : undefined}
                control={(item, aria) => (
                  <Select
                    aria-label={aria}
                    value={item.value}
                    onValueChange={(m) => item.set(m as Mode)}
                    options={[
                      { value: "fleet", label: "The fleet default", description: "Follows the controller's answers. A site is found by its name on this instance." },
                      { value: "own", label: "Its own answers", description: "The answers below." },
                    ]}
                    className="sm:max-w-96"
                  />
                )}
              />
            </fieldset>
          )}
          {one && <InUse saved={one.body} />}
          {multi && fallback.length > 0 && (
            <p className="text-[13px] text-warn">
              The chosen site does not exist on {fallback.join(", ")}, so {fallback.length === 1 ? "it answers" : "they answer"} with npme's page. Create a site of
              that name there, or choose other answers.
            </p>
          )}
          <fieldset disabled={locked} className="grid min-w-0 gap-6 lg:grid-cols-2">
            <section className="space-y-3">
              <div>
                <h3 className="text-sm font-medium">When an address is blocked</h3>
                <p className="text-[13px] text-muted">
                  Scanner and CrowdSec blocks, blocked ranges and user agents, on every host without its own answer (not the admin host; captcha decisions show
                  the captcha).
                </p>
              </div>
              <AnswerField field={form.field("blocked")} limited={false} disabled={locked} multi={multi} />
            </section>
            <section className="space-y-3">
              <div>
                <h3 className="text-sm font-medium">When a visitor is rate-limited</h3>
                <p className="text-[13px] text-muted">Requests the DoS limits refuse (Rules → DoS limits), on every host without its own answer.</p>
              </div>
              <AnswerField field={form.field("limited")} limited disabled={locked} multi={multi} />
            </section>
          </fieldset>
          <FleetSaveBar form={form} label="Save answers" readOnly={!canWrite} readOnlyText="Changing the answers needs the settings:write permission." />
        </form>
      )}
    </QueryState>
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

/** Rules → Responses: what nginx answers blocked addresses and limited requests; under All every instance. */
export function ResponsesTab() {
  return (
    <Card>
      <CardHeader
        title="Responses"
        description="What a blocked address or a rate-limited visitor gets. Hosts can choose their own answer (host form → Responses). A controller shares its answers with the fleet as the default. Saved changes reload nginx and are recorded in the audit log."
      />
      <CardContent>
        <ResponsesForm />
      </CardContent>
    </Card>
  );
}
