import { TriangleAlert } from "lucide-react";
import { useEffect, useId } from "react";
import { qk } from "../../api/keys";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Select } from "../../components/ui/select";
import { Skeleton } from "../../components/ui/skeleton";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import {
  FfField,
  FfNumber,
  FfOwn,
  FfSwitchRow,
  FleetSaveBar,
  FleetScope,
  FleetStale,
  keepSecret,
  ownSwitch,
  ownText,
  SecretControl,
  secretRequired,
  secretText,
  secretToSend,
  useFleetAll,
  useFleetForm,
  type OwnBinding,
  type SecretValue,
} from "../fleet/FleetForm";
import { InstanceProvider } from "../fleet/instance";
import { useLiveFleet } from "../fleet/lists";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { insecureTransport, saveCrowdSecSettings, skipText, useCrowdSecStatus, useSyncCrowdSec, type CrowdSecSettings, type CrowdSecStatus } from "./crowdsec";
import { CrowdSecDecisionsDialog } from "./CrowdSecDecisionsDialog";

const origins = ["crowdsec", "cscli", "CAPI", "lists", "console"];

type Provider = "none" | "turnstile" | "hcaptcha";

type Values = {
  enabled: boolean;
  lapi_url: string;
  poll_seconds: number;
  origins: string[];
  key: SecretValue;
  machine_id: string;
  machine_password: SecretValue;
  appsec_url: string;
  access_log_file: boolean;
  remove_protected: boolean;
  captcha_provider: Provider;
  captcha_site_id: string;
  captcha_secret: SecretValue;
  captcha_grace_minutes: number;
};

const toValues = (s: CrowdSecSettings): Values => ({
  enabled: s.enabled,
  lapi_url: s.lapi_url,
  poll_seconds: s.poll_seconds,
  origins: s.origins ?? [],
  key: keepSecret,
  machine_id: s.machine_id,
  machine_password: keepSecret,
  appsec_url: s.appsec_url,
  access_log_file: s.access_log_file,
  remove_protected: s.remove_protected,
  captcha_provider: (s.captcha_provider || "none") as Provider,
  captcha_site_id: s.captcha_site_id,
  captcha_secret: keepSecret,
  captcha_grace_minutes: s.captcha_grace_minutes || 240,
});

/**
 * Local API, key, machine login, AppSec, the access log file and the captcha provider (with site key and secret)
 * belong to each instance: edited per instance under All. Sync interval, origins, the removal of protected decisions
 * and the captcha grace time are one value for all.
 */
const own = ["enabled", "lapi_url", "key", "machine_id", "machine_password", "appsec_url", "access_log_file", "captcha_provider", "captcha_site_id", "captcha_secret"] as const;

const providers = [
  { value: "none", label: "None (captcha decisions are skipped)" },
  { value: "turnstile", label: "Cloudflare Turnstile" },
  { value: "hcaptcha", label: "hCaptcha" },
];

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
          {s.addresses.toLocaleString()} address{s.addresses === 1 ? "" : "es"}
          {s.ranges > 0 && ` and ${s.ranges.toLocaleString()} range${s.ranges === 1 ? "" : "s"}`} blocked from {s.decisions.toLocaleString()} decision
          {s.decisions === 1 ? "" : "s"}
          {s.captcha > 0 && `, ${s.captcha.toLocaleString()} with captcha`}
        </span>
        <span className="text-muted">{s.last_success_at ? `last success ${formatDateTime(s.last_success_at)}` : "no successful sync yet"}</span>
      </p>
      {s.last_error && <p className="text-danger">Last sync failed: {s.last_error}. The current blocks stay.</p>}
      {s.alerts === "failing" && <p className="text-danger">Pushing scanner blocks failed: {s.alert_error}. npme retries.</p>}
      {s.protected_error && (
        <p className="text-danger">Removing a decision of a never-blocked address failed: {s.protected_error}. npme retries in 5 minutes.</p>
      )}
      {s.protected_removed_24h > 0 && (
        <p className="text-[13px] text-muted">
          {s.protected_removed_24h.toLocaleString()} decision{s.protected_removed_24h === 1 ? "" : "s"} of never-blocked addresses removed in the last 24 hours
        </p>
      )}
      {skipped.length > 0 && (
        <p className="text-[13px] text-muted">Skipped: {skipped.map(([k, n]) => `${n} ${skipText[k] ?? k}`).join(", ")}</p>
      )}
    </div>
  );
}

const pickStatus = (b: unknown) => [b as CrowdSecStatus];

/** Sync now of one instance (inside its InstanceProvider). */
function SyncButton() {
  const sync = useSyncCrowdSec();
  return (
    <Button
      variant="secondary"
      size="sm"
      pending={sync.isPending}
      onClick={() =>
        sync.mutate(undefined, {
          onSuccess: () => toast({ title: "Sync started" }),
          onError: (e) => {
            const p = toProblem(e);
            toast({ tone: "danger", title: p.detail ?? "The sync could not start", description: p.hint });
          },
        })
      }
    >
      Sync now
    </Button>
  );
}

/**
 * The CrowdSec state of every instance (get-fleet-live get-crowdsec-status), one row each with its own Sync now and
 * decisions.
 */
function FleetCrowdSecStatus() {
  const can = useCan();
  const { query, instances } = useLiveFleet<CrowdSecStatus>("get-crowdsec-status", {}, pickStatus, { key: qk.crowdsecStatus, refetchInterval: 30_000 });
  return (
    <QueryState query={query} loading={<Skeleton className="h-24" />} isEmpty={() => false}>
      {(items) => {
        const byId = new Map(items.map((x) => [x._instance ?? "local", x]));
        return (
          <div className="space-y-2">
            <p className="text-sm font-medium">Every instance</p>
            <Table>
              <THead>
                <tr>
                  <TH>Instance</TH>
                  <TH>State</TH>
                  <TH className="hidden sm:table-cell">Blocked</TH>
                  <TH className="hidden md:table-cell">Last success</TH>
                  <TH>
                    <span className="sr-only">Actions</span>
                  </TH>
                </tr>
              </THead>
              <TBody>
                {(instances ?? []).map((i) => {
                  const st = byId.get(i.id);
                  const on = st !== undefined && st.state !== "off";
                  const writable = i.ref === null || i.state === "online";
                  return (
                    <TR key={i.id}>
                      <TD>
                        <span className="font-medium">{i.name}</span>
                      </TD>
                      <TD>
                        {st ? (
                          <span className="block">
                            <Badge tone={st.state === "ok" ? "ok" : st.state === "failing" ? "danger" : "neutral"} dot>
                              {st.state}
                            </Badge>
                            {st.last_error && <span className="mt-0.5 block max-w-64 truncate text-xs text-danger" title={st.last_error}>{st.last_error}</span>}
                          </span>
                        ) : (
                          <span className="text-[13px] text-muted">{i.error === "instance_offline" ? "Instance offline" : i.error ? `Unknown (${i.error})` : "Unknown"}</span>
                        )}
                      </TD>
                      <TD className="hidden text-[13px] tabular-nums sm:table-cell">
                        {on ? `${st.addresses.toLocaleString()} addresses${st.ranges > 0 ? `, ${st.ranges.toLocaleString()} ranges` : ""}` : "–"}
                      </TD>
                      <TD className="hidden text-[13px] md:table-cell">{on && st.last_success_at ? formatRelative(st.last_success_at) : "–"}</TD>
                      <TD className="text-right">
                        {on && writable && (
                          <InstanceProvider value={i.ref}>
                            <span className="inline-flex flex-wrap justify-end gap-1.5">
                              {can("scanner:write", "*") && <SyncButton />}
                              <CrowdSecDecisionsDialog />
                            </span>
                          </InstanceProvider>
                        )}
                      </TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          </div>
        );
      }}
    </QueryState>
  );
}

/** The state, Sync now and the decisions of one instance (its settings say CrowdSec is on). */
function OneStatus() {
  const can = useCan();
  const status = useCrowdSecStatus(true);
  const sync = useSyncCrowdSec();
  return (
    <>
      <QueryState query={status} loading={<Skeleton className="h-10" />}>
        {(s) => <StatusLine s={s} />}
      </QueryState>
      <div className="flex flex-wrap gap-2">
        {can("scanner:write", "*") && (
          <Button variant="secondary" pending={sync.isPending} onClick={() => sync.mutate(undefined, { onSuccess: () => toast({ title: "Sync started" }) })}>
            Sync now
          </Button>
        )}
        <CrowdSecDecisionsDialog />
      </div>
      <ProblemAlert problem={sync.error ? toProblem(sync.error) : null} />
    </>
  );
}

/** Only the instances whose captcha provider is not none (their site key and secret). */
function withCaptcha<T>(o: OwnBinding<T>, provider: (id: string) => Provider | undefined): OwnBinding<T> {
  return { ...o, items: o.items.filter((i) => (provider(i.id) ?? "none") !== "none") };
}

/** The settings (of every instance under All) and, on one instance, its state. */
export function CrowdSecBody() {
  const id = useId();
  const can = useCan();
  const readOnly = !can("settings:write", "*");
  const form = useFleetForm<CrowdSecSettings, Values>({
    op: "get-crowdsec-settings",
    queryKey: qk.crowdsecSettings,
    what: "CrowdSec settings",
    toValues,
    own,
    validate: {
      poll_seconds: (v) => (Number.isInteger(v) && v >= 10 && v <= 300 ? undefined : "Enter a number from 10 to 300."),
      captcha_grace_minutes: (v) => (Number.isInteger(v) && v >= 5 && v <= 10080 ? undefined : "Enter a number from 5 to 10080."),
      key: secretRequired("Enter the key."),
      machine_password: secretRequired("Enter the password."),
      captcha_secret: secretRequired("Enter the secret key."),
    },
    write: (ref, v) =>
      saveCrowdSecSettings(
        {
          enabled: v.enabled,
          lapi_url: v.lapi_url.trim(),
          poll_seconds: v.poll_seconds,
          origins: v.origins,
          key: secretToSend(v.key),
          machine_id: v.machine_id.trim(),
          machine_password: secretToSend(v.machine_password),
          appsec_url: v.appsec_url.trim(),
          access_log_file: v.access_log_file,
          remove_protected: v.remove_protected,
          captcha_provider: v.captcha_provider,
          captcha_site_id: v.captcha_provider === "none" ? "" : v.captcha_site_id.trim(),
          captcha_secret: secretToSend(v.captcha_secret),
          captcha_grace_minutes: v.captcha_grace_minutes,
        },
        ref,
      ),
  });
  const body = new Map(form.rows.map((r) => [r.id, r.body]));
  const provider = (rid: string) => form.valueOn(rid, "captcha_provider");
  const anyCaptcha = form.some("captcha_provider", (p) => p !== "none");
  const warn = form.rows.some((r) => insecureTransport(form.valueOn(r.id, "lapi_url") ?? ""));
  const turningOn = form.own("enabled").items.filter((i) => i.value && !body.get(i.id)?.enabled);
  const one = form.rows.length === 1 && !form.scope.multi ? form.rows[0] : undefined;
  const originsField = form.field("origins");
  return (
    <QueryState query={form.query} loading={<Skeleton className="h-40" />} isEmpty={() => false}>
      {() => (
        <div className="space-y-5">
          {one?.body.enabled && <OneStatus />}
          <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-5">
            <FleetScope form={form} />
            <FleetStale form={form} what="configuration" />
            <fieldset disabled={readOnly} className="min-w-0 space-y-5">
              <FfOwn
                own={form.own("enabled")}
                label="Block addresses from CrowdSec"
                help="npme pulls ban decisions from the Local API and closes the connection of those addresses, like the scanner blocker."
                control={ownSwitch}
              />
              <div className="grid gap-5 sm:grid-cols-2">
                <FfOwn own={form.own("lapi_url")} label="Local API URL" help="For example http://crowdsec:8080" control={ownText({ mono: true })} />
                <FfNumber field={form.field("poll_seconds")} label="Seconds between syncs" min={10} max={300} unit="s" inputClassName="sm:max-w-32" help="10 to 300." />
              </div>
              <FfOwn
                own={form.own("key")}
                label="Bouncer key"
                format={secretText}
                help={
                  <>
                    From <span className="font-mono">cscli bouncers add npme</span>. Never shown again after saving.
                  </>
                }
                control={(item, aria) => <SecretControl item={item} stored={body.get(item.id)?.key_set ?? false} ariaLabel={`New ${aria.toLowerCase()}`} />}
              />
              <FfField field={originsField} label="Decision origins" format={(v) => (v.length === 0 ? "all" : v.join(", "))} help="None ticked = all origins.">
                <div className="flex flex-wrap gap-x-5 gap-y-2">
                  {origins.map((o) => (
                    <div key={o} className="flex items-center gap-2">
                      <Checkbox
                        id={`${id}-o-${o}`}
                        checked={originsField.mixed ? (originsField.values.some((x) => x.value.includes(o)) ? "indeterminate" : false) : (originsField.value ?? []).includes(o)}
                        onCheckedChange={(c) => {
                          // A click on a mixed field starts from the origins every instance has.
                          const cur = originsField.value ?? origins.filter((x) => originsField.values.every((v) => v.value.includes(x)));
                          originsField.set(c === true ? [...cur.filter((x) => x !== o), o] : cur.filter((x) => x !== o));
                        }}
                      />
                      <label htmlFor={`${id}-o-${o}`} className="text-sm">
                        {o}
                      </label>
                    </div>
                  ))}
                </div>
              </FfField>

              <div className="space-y-5 border-t border-line pt-5">
                <h3 className="text-sm font-semibold">Report scanner blocks</h3>
                <p className="-mt-3 text-[13px] text-muted">
                  With a machine login, npme sends every automatic scanner block to the Local API as an alert with a ban (scenario{" "}
                  <span className="font-mono">npme/scanner</span>), so your other bouncers block the address too.
                </p>
                <FfOwn own={form.own("machine_id")} label="Machine name" help="Empty: nothing is reported." control={ownText({ mono: true, maxLength: 255, className: "max-w-md" })} />
                <FfOwn
                  own={form.own("machine_password")}
                  label="Machine password"
                  format={secretText}
                  help={
                    <>
                      From <span className="font-mono">cscli machines add npme --password &lt;password&gt;</span>.
                    </>
                  }
                  control={(item, aria) => <SecretControl item={item} stored={body.get(item.id)?.machine_password_set ?? false} ariaLabel={`New ${aria.toLowerCase()}`} />}
                />
                <FfSwitchRow
                  field={form.field("remove_protected")}
                  label="Remove CrowdSec decisions for never-blocked addresses"
                  help="Needs the machine login. When a CrowdSec decision bans exactly one address that npme never blocks (your allow list and hostname entries, fleet addresses), npme deletes it at the Local API, so your other bouncers drop it too. At most once per address every 5 minutes. Ranges, trusted proxies and private addresses are never deleted."
                />
              </div>

              <div className="space-y-5 border-t border-line pt-5">
                <h3 className="text-sm font-semibold">AppSec (web application firewall)</h3>
                <FfOwn
                  own={form.own("appsec_url")}
                  label="AppSec URL"
                  help={`Hosts with "CrowdSec AppSec" on check every request here (method, address and headers; never the body). Empty: ${
                    form.rows.length === 1 ? form.rows[0].body.appsec_effective_url || "http://<Local API host>:7422/" : "http://<Local API host>:7422/"
                  }. If the check fails or takes longer than 500 ms, the request is allowed.`}
                  control={ownText({ mono: true, placeholder: "http://crowdsec:7422", className: "max-w-md" })}
                />
              </div>

              <div className="space-y-5 border-t border-line pt-5">
                <FfOwn
                  own={form.own("access_log_file")}
                  label="Write an access log file for CrowdSec"
                  help={
                    <>
                      Every request goes to <span className="font-mono">{form.rows[0]?.body.access_log_path || "/data/logs/access.log"}</span> in nginx's combined
                      format with the host in front, so the CrowdSec nginx parser reads it. Share the folder with the CrowdSec container (see README). Works also
                      while blocking is off.
                    </>
                  }
                  control={ownSwitch}
                />
              </div>

              <div className="space-y-5 border-t border-line pt-5">
                <h3 className="text-sm font-semibold">Captcha</h3>
                <p className="-mt-3 text-[13px] text-muted">
                  Addresses with a CrowdSec captcha decision get a check page on proxy, site and app hosts. After they solve it, they are not asked again for the
                  grace time.
                </p>
                <FfOwn
                  own={form.own("captcha_provider")}
                  label="Provider"
                  format={(v) => providers.find((p) => p.value === v)?.label ?? v}
                  control={(item, aria) => (
                    <Select value={item.value} onValueChange={(v) => item.set(v as Provider)} options={providers} className="sm:max-w-80" aria-label={aria} />
                  )}
                />
                {anyCaptcha && (
                  <>
                    <div className="grid gap-5 sm:grid-cols-2">
                      <FfOwn own={withCaptcha(form.own("captcha_site_id"), provider)} label="Site key" control={ownText({ mono: true, maxLength: 255 })} />
                      <FfNumber
                        field={form.field("captcha_grace_minutes")}
                        label="Grace time in minutes"
                        min={5}
                        max={10080}
                        unit="min"
                        inputClassName="sm:max-w-32"
                        help="5 to 10080 (7 days)."
                      />
                    </div>
                    <FfOwn
                      own={withCaptcha(form.own("captcha_secret"), provider)}
                      label="Secret key"
                      format={secretText}
                      help="The secret key of the site at the provider. Never shown again after saving."
                      control={(item, aria) => <SecretControl item={item} stored={body.get(item.id)?.captcha_secret_set ?? false} ariaLabel={`New ${aria.toLowerCase()}`} />}
                    />
                  </>
                )}
              </div>
            </fieldset>
            {warn && (
              <p role="status" className="flex gap-2 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
                <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
                The Local API address uses http with a public host name or address: the bouncer key crosses the network in plain text. Use https or a private
                network.
              </p>
            )}
            {turningOn.length > 0 && (
              <p className="text-[13px] text-muted">
                Saving checks the Local API with the key before CrowdSec turns on{form.scope.multi ? ` (${turningOn.map((i) => i.name).join(", ")})` : ""}.
              </p>
            )}
            <FleetSaveBar
              form={form}
              label="Save"
              readOnly={readOnly}
              readOnlyText="You can see these settings, but changing them needs the settings:write permission."
              fields={["lapi_url", "poll_seconds", "machine_id", "appsec_url", "captcha_provider", "captcha_site_id", "captcha_grace_minutes"]}
            />
          </form>
        </div>
      )}
    </QueryState>
  );
}

/** Settings card "CrowdSec" (anchor #crowdsec). Under All the state and settings of every instance. */
export function CrowdSecCard() {
  const can = useCan();
  const all = useFleetAll();
  const allowed = can("logs:read", "*");
  // The page loads lazily, so the browser's own anchor jump has nothing to jump to yet.
  useEffect(() => {
    if (allowed && window.location.hash === "#crowdsec") document.getElementById("crowdsec")?.scrollIntoView();
  }, [allowed]);
  if (!allowed) return null;
  return (
    <Card id="crowdsec" className="scroll-mt-20">
      <CardHeader
        title="CrowdSec"
        description="Close the connection of addresses that CrowdSec bans, show captcha decisions a check page, check requests with AppSec, and report scanner blocks back to CrowdSec."
      />
      <CardContent className="space-y-5">
        {all && <FleetCrowdSecStatus />}
        <CrowdSecBody />
      </CardContent>
    </Card>
  );
}
