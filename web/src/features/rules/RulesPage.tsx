import { ChevronRight, ListChecks } from "lucide-react";
import { useCallback, useMemo, useState, type ReactNode } from "react";
import { useForm, useWatch, type Control, type FieldErrors } from "react-hook-form";
import { Link, useLocation, useNavigate } from "react-router";
import type { Problem } from "../../api/client";
import type { components } from "../../api/schema";
import { CodeBlock } from "../../components/CodeBlock";
import { EmptyState } from "../../components/EmptyState";
import { FormField } from "../../components/FormField";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Skeleton } from "../../components/ui/skeleton";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { Textarea } from "../../components/ui/textarea";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { DEFAULT_STATE } from "../analytics/state";
import { InstanceProvider, useInstance } from "../fleet/instance";
import { selectionRef, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { hostsQuery, type Host } from "../hosts/api";
import { requestsHref } from "../threats/api";
import { saveScannerSettings, useScannerSettings, type ScannerSettings, type ScannerSettingsInput } from "../scanner/api";
import { parsePatternLines } from "../scanner/patterns";
import { useFleetRules, useScannerRules, type RulesView } from "./api";
import { AppSecHosts } from "./AppSecHosts";
import { ruleDefaults as defaults } from "./compare";
import { HoneypotList } from "./HoneypotCard";
import { HoneypotStatsCard } from "./HoneypotStatsCard";
import { RulesInstances } from "./Instances";
import { countParts, floodText, requestRateText, ruleHitCond, ruleSentence, ruleTitle, type RuleId } from "./model";
import { FormSwitch, LimitsTable, OverrideButton, RuleCard, SwitchRow, type LimitRow } from "./RuleCard";
import { ResponsesTab } from "./ResponsesTab";
import { RuleSharing } from "./Sharing";
import { firstErrorTab, FLEET_TABS, FORM_TABS, ruleScope, rulesTabNames, scopeHelp, scopeText, tabOfHash, type RulesTab } from "./tabs";
import { UserAgentsSettings, type UAValues } from "./UserAgentsCard";

type Rules = components["schemas"]["ScannerRulesBody"];

/** This instance's own rules from its stored settings. */
function ownRules(s: ScannerSettings): Rules {
  return {
    enabled: s.enabled,
    threshold: s.threshold,
    window_minutes: s.window_minutes,
    block_minutes: s.block_minutes,
    escalate: s.escalate,
    not_found_threshold: s.not_found_threshold,
    builtin_patterns: s.builtin_patterns,
    custom_patterns: s.custom_patterns ?? [],
    ipv6_prefix_block: s.ipv6_prefix_block ?? "off",
    host_sweep: s.host_sweep ?? defaults.host_sweep,
    default_server: s.default_server ?? defaults.default_server,
    no_user_agent: s.no_user_agent ?? defaults.no_user_agent,
    user_agents: s.user_agents ?? defaults.user_agents,
    honeypot: s.honeypot ?? defaults.honeypot,
    request_rate: s.request_rate ?? defaults.request_rate,
    rate_limit: s.rate_limit ?? defaults.rate_limit,
  };
}

type Values = UAValues & {
  enabled: boolean;
  threshold: number;
  window_minutes: number;
  block_minutes: number;
  escalate: boolean;
  ipv6_64: boolean;
  never_block_private: boolean;
  builtin_patterns: boolean;
  /** Own path patterns, one per line. */
  custom: string;
  nf_on: boolean;
  nf: number;
  hs_on: boolean;
  hs_hosts: number;
  hs_window: number;
  ds_on: boolean;
  nu_on: boolean;
  ua_on: boolean;
  hp_on: boolean;
  rr_on: boolean;
  rr_rate: number;
  rr_burst: number;
  /** "" = off */
  rr_upstream: string;
  /** "" = off */
  rr_conn: string;
  tot_on: boolean;
  tot_rate: number;
  tot_burst: number;
  rl_on: boolean;
  rl_threshold: number;
};

const toValues = (r: Rules, neverBlockPrivate: boolean): Values => ({
  enabled: r.enabled,
  threshold: r.threshold,
  window_minutes: r.window_minutes,
  block_minutes: r.block_minutes,
  escalate: r.escalate,
  ipv6_64: r.ipv6_prefix_block === "64",
  never_block_private: neverBlockPrivate,
  builtin_patterns: r.builtin_patterns,
  custom: (r.custom_patterns ?? []).join("\n"),
  nf_on: r.not_found_threshold > 0,
  nf: r.not_found_threshold > 0 ? r.not_found_threshold : 100,
  hs_on: r.host_sweep.enabled,
  hs_hosts: r.host_sweep.hosts,
  hs_window: r.host_sweep.window_minutes,
  ds_on: r.default_server.enabled,
  nu_on: r.no_user_agent.enabled,
  ua_on: r.user_agents.enabled,
  hp_on: (r.honeypot ?? defaults.honeypot).enabled,
  ua_off: r.user_agents.builtin_off ?? [],
  ua_ban: r.user_agents.builtin_ban ?? [],
  ua_custom: (r.user_agents.custom ?? []).map((e) => ({ pattern: e.pattern, ban: e.ban ?? false })),
  rr_on: r.request_rate.enabled,
  rr_rate: r.request_rate.rate,
  rr_burst: r.request_rate.burst,
  rr_upstream: r.request_rate.upstream_concurrency > 0 ? String(r.request_rate.upstream_concurrency) : "",
  rr_conn: r.request_rate.conn_per_address > 0 ? String(r.request_rate.conn_per_address) : "",
  tot_on: r.request_rate.total.enabled,
  tot_rate: r.request_rate.total.rate,
  tot_burst: r.request_rate.total.burst,
  rl_on: r.rate_limit.enabled,
  rl_threshold: r.rate_limit.threshold,
});

const optional = (s: string) => (s.trim() === "" ? 0 : Number(s));

const fromValues = (v: Values): Rules => ({
  enabled: v.enabled,
  threshold: v.threshold,
  window_minutes: v.window_minutes,
  block_minutes: v.block_minutes,
  escalate: v.escalate,
  ipv6_prefix_block: v.ipv6_64 ? "64" : "off",
  not_found_threshold: v.nf_on ? v.nf : 0,
  builtin_patterns: v.builtin_patterns,
  custom_patterns: parsePatternLines(v.custom).patterns,
  host_sweep: { enabled: v.hs_on, hosts: v.hs_hosts, window_minutes: v.hs_window },
  default_server: { enabled: v.ds_on },
  no_user_agent: { enabled: v.nu_on },
  user_agents: { enabled: v.ua_on, builtin_off: v.ua_off, builtin_ban: v.ua_ban, custom: v.ua_custom },
  honeypot: { enabled: v.hp_on },
  request_rate: {
    enabled: v.rr_on,
    rate: v.rr_rate,
    burst: v.rr_burst,
    upstream_concurrency: optional(v.rr_upstream),
    conn_per_address: optional(v.rr_conn),
    total: { enabled: v.tot_on, rate: v.tot_rate, burst: v.tot_burst },
  },
  rate_limit: { enabled: v.rl_on, threshold: v.rl_threshold },
});

/** The PUT body: the rules, never_block_private and the stored allow list (allow_hosts left out: it stays). */
const toBody = (r: Rules, neverBlockPrivate: boolean, saved: ScannerSettings): ScannerSettingsInput => ({
  ...r,
  ipv6_prefix_block: r.ipv6_prefix_block === "64" ? "64" : "off",
  never_block_private: neverBlockPrivate,
  allow_cidrs: saved.allow_cidrs ?? [],
});

/**
 * The stored settings with the scanner blocker turned on ("Turn it on" where the blocker is off); null while the
 * instance uses the rules the fleet controller shares (then the controller decides).
 */
export function scannerOnBody(saved: ScannerSettings): ScannerSettingsInput | null {
  if (saved.fleet_rules) return null;
  return toBody({ ...ownRules(saved), enabled: true }, saved.never_block_private, saved);
}

function intIn(min: number, max: number) {
  return (v: number) => (Number.isInteger(v) && v >= min && v <= max) || `Enter a whole number from ${min.toLocaleString("en-GB")} to ${max.toLocaleString("en-GB")}.`;
}

function optionalIn(min: number, max: number) {
  return (v: string) => v.trim() === "" || intIn(min, max)(Number(v));
}

const num = { valueAsNumber: true } as const;

/** Per-rule counters: summed over the instances under All. */
type Counters = { items: Map<string, { hits: number; blocks: number }>; since: string };

function counters(views: RulesView[]): Counters {
  const items = new Map<string, { hits: number; blocks: number }>();
  let since = "";
  for (const v of views) {
    for (const r of v.rules ?? []) {
      const c = items.get(r.id) ?? { hits: 0, blocks: 0 };
      items.set(r.id, { hits: c.hits + r.hits_24h, blocks: c.blocks + r.blocks_24h });
    }
    // The youngest start: "since start" when one instance started less than a day ago.
    if (since === "" || Date.parse(v.since) > Date.parse(since)) since = v.since;
  }
  return { items, since };
}

function NumberField({
  name,
  label,
  help,
  min,
  max,
  error,
  register,
}: {
  name: keyof Values;
  label: string;
  help?: string;
  min: number;
  max: number;
  error?: string;
  register: ReturnType<typeof useForm<Values>>["register"];
}) {
  return (
    <FormField label={label} required error={error} help={help}>
      <Input type="number" inputMode="numeric" min={min} max={max} className="sm:max-w-40" {...register(name as "threshold", { ...num, validate: intIn(min, max) })} />
    </FormField>
  );
}

type FormProps = {
  saved: ScannerSettings;
  view: RulesView;
  counts: Counters;
  limits: LimitRow[];
  honeypots: Tagged<RulesView>[];
  showInstance: boolean;
  inFleet: boolean;
  canWrite: boolean;
  /** The open tab; the form keeps every form tab mounted and shows the open one. */
  tab: RulesTab;
  /** Opens the tab of the first invalid field after a failed save. */
  onTab: (t: RulesTab) => void;
  /** Under All: the fleet scope badge of a rule (where it is on). */
  scope?: (id: RuleId) => ReactNode;
};

function RulesForm({ saved, view, counts, limits, honeypots, showInstance, inFleet, canWrite, tab, onTab, scope }: FormProps) {
  const inst = useInstance();
  const managed = view.source === "fleet";
  const shown = managed && saved.fleet_rules ? saved.fleet_rules : ownRules(saved);
  const initial = () => toValues(shown, saved.never_block_private);
  const form = useForm<Values>({ defaultValues: initial() });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  // The settings have no updated_at; their values are the version.
  const guard = useStaleGuard(form, JSON.stringify(initial()), initial, pending);
  const errors = form.formState.errors;
  const w = useWatch({ control: form.control });
  const locked = managed || !canWrite;
  const overrides = view.overrides ?? [];
  const offHere = new Set((view.rules ?? []).filter((r) => r.off_here).map((r) => r.id));
  const counter = (id: RuleId) => {
    const c = counts.items.get(id);
    return c ? <RuleCounter id={id} hits={c.hits} blocks={c.blocks} since={counts.since} /> : undefined;
  };
  const override = (id: RuleId) => (managed && canWrite ? <OverrideButton id={id} overrides={overrides} /> : undefined);
  const custom = parsePatternLines(w.custom ?? "");
  const builtinPatterns = saved.builtin ?? [];

  const invalid = (e: FieldErrors<Values>) => {
    const t = firstErrorTab(Object.keys(e));
    if (t && t !== tab) onTab(t);
  };
  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      // A managed instance changes only never_block_private; its stored own rules go back unchanged.
      const body = managed ? toBody(ownRules(saved), v.never_block_private, saved) : toBody(fromValues(v), v.never_block_private, saved);
      await saveScannerSettings(body, inst);
      form.reset({ ...v, custom: parsePatternLines(v.custom).patterns.join("\n") });
      toast({ title: "Rules saved", description: "A change of the request rate reloads nginx in the background." });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  }, invalid);

  const card = (id: RuleId, sentence: string, toggle: keyof Values | null, children?: ReactNode) => (
    <RuleCard
      title={ruleTitle(id)}
      scope={scope?.(id)}
      sentence={sentence}
      toggle={toggle ? <FormSwitch control={form.control} name={toggle} label={ruleTitle(id)} /> : undefined}
      counter={counter(id)}
      offHere={offHere.has(id)}
      override={override(id)}
      locked={locked}
    >
      {children}
    </RuleCard>
  );

  return (
    <form
      noValidate
      onSubmit={submit}
      // Enter in a table search box (honeypots, limited hosts) must not save the rules.
      onKeyDown={(e) => {
        if (e.key === "Enter" && (e.target as HTMLElement).getAttribute("type") === "search") e.preventDefault();
      }}
      className="space-y-5"
      hidden={!FORM_TABS.includes(tab)}
    >
      {saved.stored_invalid && (
        <p role="alert" className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-sm">
          The stored scanner settings were unreadable, so the scanner blocker is off. The form shows the defaults: check them and save.
        </p>
      )}
      {managed && (
        <div role="note" className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px]">
          <Badge tone="accent">Shared by {view.controller || "the controller"}</Badge>
          <span className="text-muted">These rules come from the fleet controller; change them there. You can turn single rules off on this instance.</span>
        </div>
      )}
      {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
      <div className="space-y-5" hidden={tab !== "blocking"}>
      <Card>
        <CardHeader title="Thresholds" description="How the hits of the rules below turn into a block. Hits of all rules count together." />
        <CardContent className="space-y-5">
          <fieldset disabled={locked} className="min-w-0 space-y-5">
            <SwitchRow
              control={form.control}
              name="enabled"
              label="Block scanners automatically"
              help="An address with enough hits within the window is blocked on all hosts except the admin host. Off: nothing is blocked automatically; blocks by hand still work."
            />
            <div className="grid gap-5 sm:grid-cols-3">
              <NumberField register={form.register} name="threshold" label="Threshold" help="Hits in the window that block an address (1 to 1,000)." min={1} max={1000} error={errors.threshold?.message} />
              <NumberField register={form.register} name="window_minutes" label="Window" help="Minutes (1 to 60)." min={1} max={60} error={errors.window_minutes?.message} />
              <NumberField register={form.register} name="block_minutes" label="Block duration" help="Minutes (1 to 43,200 = 30 days)." min={1} max={43200} error={errors.block_minutes?.message} />
            </div>
            <SwitchRow control={form.control} name="escalate" label="Longer blocks for repeat offenders" help="Each new automatic block of the same address in 30 days lasts twice as long, up to 30 days." />
            <SwitchRow
              control={form.control}
              name="ipv6_64"
              label="Block the whole IPv6 /64"
              help="An automatic block of an IPv6 address covers its /64, because one client usually owns a whole /64. If the /64 holds a never-blocked address, only the address is blocked. Such a block reloads nginx, at most once a minute."
            />
          </fieldset>
          <fieldset disabled={!canWrite} className="min-w-0">
            <SwitchRow
              control={form.control}
              name="never_block_private"
              label="Never block private addresses"
              help="Addresses of your own networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, link-local, IPv6 ULA and 100.64.0.0/10) are never blocked or limited. Turn this off only when npme sees the real client addresses. This setting is this instance's own, also while the rules are shared."
            />
          </fieldset>
        </CardContent>
      </Card>
        {card(
          "host_sweep",
          ruleSentence("host_sweep", { hosts: w.hs_hosts, window: w.hs_window, fleet: inFleet }),
          "hs_on",
          <div className="grid gap-5 sm:grid-cols-2">
            <NumberField register={form.register} name="hs_hosts" label="Different domains" help="3 to 64." min={3} max={64} error={errors.hs_hosts?.message} />
            <NumberField register={form.register} name="hs_window" label="Within" help="Minutes (1 to 60)." min={1} max={60} error={errors.hs_window?.message} />
          </div>,
        )}
        {card("default_server", ruleSentence("default_server", {}), "ds_on")}
        {card("no_user_agent", ruleSentence("no_user_agent", {}), "nu_on")}
        {card(
          "attack_paths",
          ruleSentence("attack_paths", {}),
          "builtin_patterns",
          <>
            <details className="group">
              <summary className="inline-flex cursor-pointer items-center gap-1 text-[13px] font-medium text-accent hover:underline">
                <ChevronRight className="size-3.5 transition-transform group-open:rotate-90" aria-hidden />
                Show the {builtinPatterns.length} built-in paths
              </summary>
              <CodeBlock text={builtinPatterns.join("\n")} className="mt-2" />
            </details>
            <p className="text-[13px] text-muted">The switch turns the built-in paths on or off; your own paths below always count.</p>
            <FormField
              label="Own paths"
              error={
                custom.errors.length > 0
                  ? custom.errors.map((e) => `Line ${e.line}: ${e.message}`).join("; ")
                  : custom.patterns.length > 100
                    ? "Use at most 100 patterns."
                    : undefined
              }
              help="One per line, at most 100. /a matches the path exactly, /a* paths that start with /a, *a paths that end with a, *a* paths that contain a."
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
          </>,
        )}
        {card(
          "many_404s",
          ruleSentence("many_404s", { notFound: w.nf }),
          "nf_on",
          w.nf_on && (
            <NumberField register={form.register} name="nf" label="404 answers" help="In the window of the thresholds (20 to 10,000)." min={20} max={10000} error={errors.nf?.message} />
          ),
        )}
      </div>
      <div className="space-y-5" hidden={tab !== "user_agents"}>
        {card(
          "user_agents",
          ruleSentence("user_agents", {}),
          "ua_on",
          <UserAgentsSettings control={form.control as unknown as Control<UAValues>} builtins={saved.builtin_user_agents ?? []} disabled={locked} />,
        )}
      </div>
      <div className="space-y-5" hidden={tab !== "honeypot"}>
        {card(
          "honeypot",
          ruleSentence("honeypot", {}),
          "hp_on",
          <HoneypotList views={honeypots} showInstance={showInstance} />,
        )}
      </div>
      <div className="space-y-5" hidden={tab !== "dos"}>
        {card(
          "request_rate",
          requestRateText(w.rr_rate ?? 0, w.rr_burst ?? 0),
          "rr_on",
          <>
            <p className="text-[13px] text-muted">These are the defaults of every proxy, site and app host. Each host can inherit them, turn them off or set its own values (host form → DoS protection).</p>
            <div className="grid gap-5 sm:grid-cols-2">
              <NumberField register={form.register} name="rr_rate" label="Requests per second" help="Per address and host (1 to 10,000)." min={1} max={10000} error={errors.rr_rate?.message} />
              <NumberField register={form.register} name="rr_burst" label="Burst" help="Requests above the rate at once (0 to 100,000)." min={0} max={100000} error={errors.rr_burst?.message} />
              <FormField label="Protect the upstream: at most N requests at the same time" error={errors.rr_upstream?.message} help="Per proxy and app host; above it nginx answers 503. Empty = off. For example 20 for a PHP host.">
                <Input type="number" inputMode="numeric" min={1} max={10000} placeholder="off" className="sm:max-w-40" {...form.register("rr_upstream", { validate: optionalIn(1, 10000) })} />
              </FormField>
              <FormField label="Concurrent connections per address" error={errors.rr_conn?.message} help="Per host; above it nginx answers 503. Empty = off.">
                <Input type="number" inputMode="numeric" min={1} max={10000} placeholder="off" className="sm:max-w-40" {...form.register("rr_conn", { validate: optionalIn(1, 10000) })} />
              </FormField>
            </div>
            <SwitchRow control={form.control} name="tot_on" label="Total per address across all hosts" help="Also limits a client that spreads its requests over many hosts." />
            {w.tot_on && (
              <div className="grid gap-5 sm:grid-cols-2">
                <NumberField register={form.register} name="tot_rate" label="Total requests per second" help="1 to 10,000." min={1} max={10000} error={errors.tot_rate?.message} />
                <NumberField register={form.register} name="tot_burst" label="Total burst" help="0 to 100,000." min={0} max={100000} error={errors.tot_burst?.message} />
              </div>
            )}
            <div>
              <h3 className="mb-2 text-sm font-medium">Limited hosts</h3>
              <LimitsTable rows={limits} showInstance={showInstance} />
            </div>
          </>,
        )}
        {card(
          "rate_limit",
          floodText(w.rl_threshold ?? 0),
          "rl_on",
          <>
            <NumberField register={form.register} name="rl_threshold" label="429 answers in one minute" help="50 to 100,000. Answers 503 of a connection limit never count." min={50} max={100000} error={errors.rl_threshold?.message} />
            <div>
              <h3 className="mb-2 text-sm font-medium">Hosts with 429 answers</h3>
              <LimitsTable rows={limits} showInstance={showInstance} only="rate" />
            </div>
          </>,
        )}
      </div>

      <ProblemAlert problem={problem} />
      {canWrite ? (
        <div className="sticky bottom-0 z-10 -mx-4 flex flex-wrap items-center justify-end gap-2 border-t border-line bg-canvas/95 px-4 py-3 backdrop-blur sm:mx-0 sm:rounded-xl sm:border sm:bg-surface/95">
          <p className="mr-auto hidden text-[13px] text-muted sm:block">Saved changes apply at once and are recorded in the audit log.</p>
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
          <Button type="submit" pending={pending} disabled={!form.formState.isDirty && !saved.stored_invalid}>
            Save rules
          </Button>
        </div>
      ) : (
        <p className="text-[13px] text-muted">You can see these rules, but changing them needs the settings:write permission.</p>
      )}
    </form>
  );
}

/** "N hits · M blocks in the last 24 h" of a rule: the hits open the requests of the rule, the blocks Blocked IPs. */
function RuleCounter({ id, hits, blocks, since }: { id: RuleId; hits: number; blocks: number; since: string }) {
  // The links keep the selection (no instance in them).
  const p = countParts(hits, blocks, since);
  const cond = ruleHitCond(id);
  return (
    <>
      {cond && hits > 0 ? (
        <Link className="text-accent hover:underline" to={requestsHref({ ...DEFAULT_STATE, traffic: "all" }, "24h", { conds: [cond] })} title="Show the requests of this rule">
          {p.hits}
        </Link>
      ) : (
        p.hits
      )}
      {" · "}
      {blocks > 0 ? (
        <Link className="text-accent hover:underline" to="/blocked-ips" title="Show the blocks on Blocked IPs">
          {p.blocks}
        </Link>
      ) : (
        p.blocks
      )}{" "}
      {p.when}
    </>
  );
}

/** The fleet scope of a rule under All: on everywhere, off everywhere, or on some instances (where it is off in the tooltip). */
function ScopeBadge({ views, id, onCompare }: { views: Tagged<RulesView>[]; id: RuleId; onCompare: () => void }) {
  const s = ruleScope(views, id);
  if (s.total < 2) return null;
  return (
    <button type="button" onClick={onCompare} className="rounded-full" title={`${scopeHelp(s, id)} Compare the instances.`}>
      <Badge tone={s.state === "mixed" ? "warn" : s.state === "on" ? "ok" : "neutral"} dot>
        {scopeText(s)}
      </Badge>
    </button>
  );
}

/** Whether every answering instance uses the same rules (same settings in use, never_block_private aside). */
function sameEverywhere(views: Tagged<RulesView>[]): boolean {
  const key = (v: RulesView) => JSON.stringify({ ...v.settings, never_block_private: false, allow_cidrs: [], allow_hosts: [] });
  return views.every((v) => key(v) === key(views[0]));
}

/** Host name of a limit row: the default server for an empty ID, "Deleted host" for an unknown one. */
function limitRows(views: Tagged<RulesView>[], names: Map<string, string> | null): LimitRow[] {
  return views.flatMap((v) =>
    (v.limits ?? []).map((l) => ({
      key: `${v._instance ?? "local"}:${l.host_id}`,
      host: l.host_id === "" ? "Default server (unknown domain)" : (names?.get(`${v._instance ?? "local"}:${l.host_id}`) ?? (names ? "Deleted host" : l.host_id)),
      instance: v._instanceName,
      rate: l.rate_limited_24h,
      conn: l.conn_limited_24h,
    })),
  );
}

/** /rules: the blocking rules of the scanner blocker, the DoS limits, the honeypot rule and the AppSec hosts, one tab each. */
export function RulesPage() {
  const fleet = useFleetInstances();
  const selection = useSelection();
  // One instance selected: its rules. All on a controller: the controller's rules plus the instances.
  const ref = selectionRef(selection.value);
  const all = fleet.isController && ref === undefined;
  return (
    <InstanceProvider value={ref ?? null}>
      <Rules all={all} />
    </InstanceProvider>
  );
}

/** The open tab, kept in the URL hash (/rules#user_agents); rule IDs open their tab. */
function useRulesTab(fleet: boolean): [RulesTab, (t: RulesTab) => void] {
  const location = useLocation();
  const navigate = useNavigate();
  const tab = tabOfHash(location.hash, fleet);
  const set = useCallback((t: RulesTab) => void navigate({ search: location.search, hash: `#${t}` }, { replace: true }), [navigate, location.search]);
  return [tab, set];
}

/**
 * The rules form of the current instance (useInstance) with its loading and error states. views: the rule views the
 * counters, limits and honeypots come from (under All every instance's; default this instance's own).
 */
function RulesEditor({ tab, onTab, all, views: fleetViews, scope }: { tab: RulesTab; onTab: (t: RulesTab) => void; all: boolean; views?: Tagged<RulesView>[]; scope?: (id: RuleId) => ReactNode }) {
  const can = useCan();
  const inst = useInstance();
  const fleet = useFleetInstances();
  const rules = useScannerRules();
  const settings = useScannerSettings();
  const { query: hostList } = useMergedList({ op: "list-hosts", local: hostsQuery, pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [], enabled: can("hosts:read") });
  const names = useMemo(() => (hostList.data ? new Map(hostList.data.map((h) => [`${h._instance ?? "local"}:${h.id}`, h.name])) : null), [hostList.data]);
  const views: Tagged<RulesView>[] = useMemo(() => {
    if (fleetViews) return fleetViews;
    return rules.data ? [{ ...rules.data, _instance: inst, _instanceName: fleet.nameOf(inst) }] : [];
  }, [fleetViews, rules.data, inst, fleet]);
  const counts = useMemo(() => counters(views), [views]);
  const limits = useMemo(() => limitRows(views, names), [views, names]);
  const inFleet = fleet.isController || rules.data?.source === "fleet";
  const error = rules.error ?? settings.error;
  if (!rules.data || !settings.data) {
    if (!FORM_TABS.includes(tab)) return null;
    return error ? <ProblemAlert problem={toProblem(error)} /> : <Skeleton className="h-96" />;
  }
  return (
    <RulesForm
      key={inst ?? "local"}
      saved={settings.data}
      view={rules.data}
      counts={counts}
      limits={limits}
      honeypots={views}
      showInstance={all}
      inFleet={inFleet}
      canWrite={can("settings:write", "*")}
      tab={tab}
      onTab={onTab}
      scope={scope}
    />
  );
}

/** The form tabs as a tab list (the page's tabs, and the inline editor of one instance under Rules → Instances). */
function TabBar({ tab, tabs, onTab, label }: { tab: RulesTab; tabs: RulesTab[]; onTab: (t: RulesTab) => void; label: string }) {
  return (
    <Tabs value={tab} onValueChange={(v) => onTab(v as RulesTab)}>
      <TabsList aria-label={label}>
        {tabs.map((t) => (
          <TabsTrigger key={t} value={t}>
            {rulesTabNames[t]}
          </TabsTrigger>
        ))}
      </TabsList>
    </Tabs>
  );
}

/** The rules form of one instance inside Rules → Instances ("Edit the settings of"): its own form tabs. */
function InlineRulesEditor() {
  const [tab, setTab] = useState<RulesTab>("blocking");
  return (
    <div className="space-y-4">
      <TabBar tab={tab} tabs={FORM_TABS} onTab={setTab} label="Rules sections of this instance" />
      <RulesEditor tab={tab} onTab={setTab} all={false} />
    </div>
  );
}

function Rules({ all }: { all: boolean }) {
  const can = useCan();
  const fleet = useFleetInstances();
  const allowed = can("logs:read", "*");
  const fleetRules = useFleetRules(allowed && all);
  const views = useMemo(() => fleetRules.query.data ?? [], [fleetRules.query.data]);
  const [tab, setTab] = useRulesTab(all);
  const tabs = (Object.keys(rulesTabNames) as RulesTab[]).filter((t) => all || !FLEET_TABS.includes(t));
  const scope = all && views.length > 1 ? (id: RuleId) => <ScopeBadge views={views} id={id} onCompare={() => setTab("instances")} /> : undefined;

  const header = <PageHeader title="Rules" description="When npme blocks or limits an address. Hits of the rules count toward the threshold; a block applies on all hosts except the admin host." />;
  if (!allowed) {
    return (
      <>
        {header}
        <EmptyState icon={<ListChecks />} title="No access to the rules" description="Your account or token needs the logs:read permission on all resources." />
      </>
    );
  }
  const same = all && views.length > 1 ? sameEverywhere(views) : null;
  return (
    <>
      {header}
      <div className="space-y-5">
        <TabBar tab={tab} tabs={tabs} onTab={setTab} label="Rules sections" />
        {all && FORM_TABS.includes(tab) && (
          <div role="note" className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px]">
            {same === true ? (
              <Badge tone="ok" dot>
                Same rules on all {views.length} instances
              </Badge>
            ) : same === false ? (
              <Badge tone="warn" dot>
                The instances use different rules
              </Badge>
            ) : null}
            <span className="text-muted">This form edits the rules of {fleet.localName} (this controller); the instances that take the shared rules use them.</span>
            <button type="button" className="font-medium text-accent hover:underline" onClick={() => setTab("instances")}>
              Compare and edit per instance
            </button>
          </div>
        )}
        <RulesEditor tab={tab} onTab={setTab} all={all} views={all ? views : undefined} scope={scope} />
        {tab === "honeypot" && <HoneypotStatsCard showInstance={all} />}
        {tab === "responses" && <ResponsesTab />}
        {tab === "appsec" && <AppSecHosts showInstance={all} />}
        {tab === "instances" && all && (
          <RulesInstances views={views} instances={fleetRules.instances} pending={fleetRules.query.isPending}>
            <InlineRulesEditor />
          </RulesInstances>
        )}
        {tab === "sharing" && all && <RuleSharing views={views} />}
      </div>
    </>
  );
}
