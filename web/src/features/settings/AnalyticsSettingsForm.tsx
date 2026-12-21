import { BarChart3, Info, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { privacyLevels } from "../../lib/privacy";
import { problemCode, toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { FfCheckbox, FfNumber, FfRadioCards, FfTextarea, FleetSaveBar, FleetScope, FleetStale, useFleetForm } from "../fleet/FleetForm";
import { invalidateFor, type InstanceRef } from "../fleet/instance";
import { groupNotes, instanceSetLabel, instanceSetText } from "../fleet/notes";
import type { AnalyticsSettings } from "../hosts/api";

/** The shared levels; the global default is marked. */
const levels = privacyLevels.map((l) => (l.value === "anonymize_after" ? { ...l, title: `${l.title} (default)` } : l));

/** How much a level removes from stored rows; same ranks as levelRank in internal/analytics (no_ip and off remove the same). */
const strictness: Record<string, number> = { full: 0, anonymize_after: 1, anonymous: 2, no_ip: 3, off: 3 };

const botOptions = [
  { value: "store", title: "Store bot requests", description: "Search engines, crawlers and scanners are stored; analytics can show or hide them." },
  { value: "drop", title: "Do not store bot requests", description: "Saves space. Bot requests still count in the request counters." },
];

type Values = {
  privacy: string;
  anonymize_days: number;
  raw_retention_days: number;
  bots: string;
  hide_own: boolean;
  hide_special: boolean;
  hide_checks: boolean;
  /** The own list, one entry per line. */
  own_extra: string;
};

/** Limits of the own list (analytics MaxOwnExtra, MaxOwnExtraHosts). */
const MAX_OWN = 100;
const MAX_OWN_HOSTS = 20;

const ownLines = (text: string) =>
  text
    .split(/[\n,]/)
    .map((l) => l.trim())
    .filter((l) => l !== "");

/** Checks the size of the own list; the server checks each entry. */
function ownError(text: string): string | undefined {
  const lines = ownLines(text);
  if (lines.length > MAX_OWN) return `At most ${MAX_OWN} entries.`;
  const names = lines.filter((l) => !/^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(l)).length;
  if (names > MAX_OWN_HOSTS) return `At most ${MAX_OWN_HOSTS} host names.`;
  return undefined;
}

/** The PUT body of the form values. */
function toBody(v: Values) {
  return {
    privacy: v.privacy,
    anonymize_days: v.anonymize_days,
    raw_retention_days: v.raw_retention_days,
    bots: v.bots,
    hide: { own: v.hide_own, special: v.hide_special, checks: v.hide_checks },
    own_extra: ownLines(v.own_extra),
  };
}

const hideOptions: { name: "hide_own" | "hide_special" | "hide_checks"; label: string }[] = [
  { name: "hide_own", label: "Own addresses — fleet servers, allow-list entries and the list below" },
  { name: "hide_special", label: "Special addresses — private, loopback, link-local and CGNAT ranges" },
  { name: "hide_checks", label: "npme's own checks — uptime probes and health checks" },
];

const dayError = (v: number) => (Number.isInteger(v) && v >= 1 && v <= 3650 ? undefined : "Enter a number between 1 and 3650 days.");

/** What a save would remove from stored data; empty when the change only affects new requests. */
function losses(saved: AnalyticsSettings, next: Values): string[] {
  const out: string[] = [];
  const from = strictness[saved.privacy] ?? 0;
  const to = strictness[next.privacy] ?? 0;
  if (to > from) {
    const global = "for hosts that use the global level";
    if (next.privacy === "anonymize_after") out.push(`Full IP addresses older than ${next.anonymize_days} days are shortened ${global}.`);
    else if (next.privacy === "anonymous") out.push(`All stored full IP addresses are shortened to their network ${global}.`);
    else out.push(`All stored IP addresses are removed ${global}.`);
  }
  // The days also apply to hosts that chose "Shorten after some days" themselves.
  if (next.anonymize_days < saved.anonymize_days) {
    out.push(
      `Full IP addresses older than ${next.anonymize_days} days (instead of ${saved.anonymize_days}) are shortened for hosts that use the “Shorten IP addresses after some days” level.`,
    );
  }
  if (next.raw_retention_days < saved.raw_retention_days) {
    out.push(`Single requests older than ${next.raw_retention_days} days are deleted (only the totals stay).`);
  }
  return out;
}

const toValues = (s: AnalyticsSettings): Values => ({
  privacy: s.privacy,
  anonymize_days: s.anonymize_days,
  raw_retention_days: s.raw_retention_days,
  bots: s.bots,
  // An instance without the setting hides everything (the defaults).
  hide_own: s.hide?.own ?? true,
  hide_special: s.hide?.special ?? true,
  hide_checks: s.hide?.checks ?? true,
  own_extra: (s.own_extra ?? []).join("\n"),
});

/** Writes the analytics settings of an instance and refreshes its analytics (answers depend on the retention). */
async function putAnalytics(inst: InstanceRef, v: Values) {
  try {
    unwrap(await clientFor(inst).PUT("/api/v1/settings/analytics", { body: toBody(v) }));
  } finally {
    await Promise.all([invalidateFor(inst, qk.analyticsSettings), invalidateFor(inst, qk.analytics)]);
  }
}

function AnalyticsSettingsBody() {
  const can = useCan();
  const readOnly = !can("settings:write");
  const form = useFleetForm<AnalyticsSettings, Values>({
    op: "get-analytics-settings",
    queryKey: qk.analyticsSettings,
    what: "Analytics settings",
    toValues,
    write: (ref, v) => putAnalytics(ref, v),
    validate: { anonymize_days: dayError, raw_retention_days: dayError, own_extra: ownError },
  });
  // What a save removes from stored data, per instance.
  const [confirm, setConfirm] = useState<string[] | null>(null);
  const [saving, setSaving] = useState(false);
  if (problemCode(form.query.error) === "analytics_unavailable") return <AnalyticsOff hint={toProblem(form.query.error).hint} />;
  const invalid = form.rows.filter((r) => r.body.stored_invalid);
  const submit = () => {
    // The same loss on several instances is listed once with their names ("All instances: …").
    const lost = groupNotes(form.plan().flatMap((p) => losses(p.current, p.next).map((l) => ({ name: p.name, text: l })))).map((g) =>
      form.scope.multi ? `${instanceSetLabel(g.names, form.scope.total)}: ${g.text}` : g.text,
    );
    if (lost.length > 0) setConfirm(lost);
    else void form.save();
  };
  return (
    <QueryState query={form.query} isEmpty={() => false}>
      {() => (
        <form
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
          className="space-y-6"
        >
          <FleetScope form={form} />
          {invalid.length > 0 && (
            <div role="alert" className="flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
              <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
              <div>
                <p className="font-medium">
                  Stored settings were unreadable{form.scope.multi ? ` on ${instanceSetText(invalid.map((r) => r.name), form.scope.total)}` : ""}. Nothing is stored until you save them.
                </p>
                <p className="mt-0.5 text-[13px] text-muted">The form shows the defaults with the level off. Choose your settings and save.</p>
              </div>
            </div>
          )}
          <FleetStale form={form} what="configuration" />
          <fieldset disabled={readOnly} className="min-w-0 space-y-6">
            <FfRadioCards
              field={form.field("privacy")}
              label="Privacy level"
              help="Countries are looked up from the full IP address before npme shortens or drops it. Hosts can choose their own level in their Analytics privacy section. Every level, also Off, keeps the request counters for Prometheus (/metrics)."
              options={levels}
              columns={1}
            />

            <div className="flex gap-3 rounded-lg border border-line bg-raised/50 px-3.5 py-3 text-[13px]">
              <Info className="mt-0.5 size-4 shrink-0 text-accent" aria-hidden />
              <div className="space-y-1">
                <p>
                  <span className="font-medium">A stricter level also applies to requests already stored.</span> Their IP addresses are shortened or
                  removed within the next hour.
                </p>
                <p className="text-muted">A looser level only applies to new requests. Data that was shortened or removed never comes back.</p>
              </div>
            </div>

            <div className="grid gap-5 sm:grid-cols-2">
              <FfNumber
                field={form.field("anonymize_days")}
                label="Shorten IP addresses after"
                required
                min={1}
                max={3650}
                unit="days"
                help="Days (1 to 3650). Used by the “Shorten IP addresses after some days” level, globally or on hosts that choose it."
              />
              <FfNumber
                field={form.field("raw_retention_days")}
                label="Keep single requests for"
                required
                min={1}
                max={3650}
                unit="days"
                help="Days (1 to 3650). After that only totals stay: per minute for 7 days, per hour for a year, per day forever."
              />
            </div>

            <FfRadioCards field={form.field("bots")} label="Bots" help="npme recognises bots by their user agent." options={botOptions} />

            <section aria-labelledby="hide-title" className="space-y-3">
              <div>
                <h3 id="hide-title" className="text-sm font-medium">
                  Hide from analytics
                </h3>
                <p className="mt-0.5 text-[13px] text-muted">
                  These requests are still stored, but the analytics views leave them out unless you choose “Show” there. A request keeps the class it got
                  when it was stored: an address added later does not change older requests.
                </p>
              </div>
              <div className="space-y-2">
                {hideOptions.map((o) => (
                  <FfCheckbox key={o.name} field={form.field(o.name)} label={o.label} />
                ))}
              </div>
              <FfTextarea
                field={form.field("own_extra")}
                label="Own addresses"
                mono
                placeholder={"203.0.113.7\n198.51.100.0/24\nhome.example.net"}
                help={`One per line: IP addresses, CIDR ranges or host names (a dynamic-DNS name is resolved every 5 minutes). At most ${MAX_OWN} entries, at most ${MAX_OWN_HOSTS} host names. The fleet's servers and the scanner allow list count as own already.`}
              />
            </section>
          </fieldset>

          <FleetSaveBar
            form={form}
            label="Save analytics settings"
            readOnly={readOnly}
            readOnlyText="You can see these settings, but changing them needs the settings:write permission."
            fields={["privacy", "anonymize_days", "raw_retention_days", "bots", "own_extra"]}
            canSaveClean={invalid.length > 0}
            onSave={submit}
          />

          <ConfirmDialog
            open={confirm !== null}
            onOpenChange={(o) => !o && setConfirm(null)}
            title="Remove stored analytics data?"
            description="Saving these analytics settings changes requests that are already stored. This cannot be undone."
            confirmLabel="Save and remove data"
            destructive
            pending={saving}
            onConfirm={async () => {
              setSaving(true);
              try {
                await form.save();
              } finally {
                setSaving(false);
                setConfirm(null);
              }
            }}
          >
            <ul className="list-disc space-y-1 pl-5 text-sm">{confirm?.map((l) => <li key={l}>{l}</li>)}</ul>
          </ConfirmDialog>
        </form>
      )}
    </QueryState>
  );
}

/** Global analytics settings: privacy level, how long single requests are kept, bots. Saving needs settings:write. */
export function AnalyticsSettingsForm() {
  return (
    <Card>
      <CardHeader
        title="Analytics"
        description="What npme stores about each request to your hosts, and for how long. Saved changes are recorded in the audit log."
      />
      <CardContent>
        <AnalyticsSettingsBody />
      </CardContent>
    </Card>
  );
}

/** Muted note for 503 analytics_unavailable: storage is off or the analytics database failed to open. */
export function AnalyticsOff({ hint }: { hint?: string }) {
  return (
    <div className="flex gap-3 rounded-lg bg-raised/60 px-3.5 py-3 text-sm">
      <BarChart3 className="mt-0.5 size-4 shrink-0 text-muted" aria-hidden />
      <div>
        <p className="font-medium">Analytics are off</p>
        <p className="mt-0.5 text-[13px] text-muted">{hint || "npme stores no requests. The request counters for Prometheus (/metrics) still count."}</p>
      </div>
    </div>
  );
}
