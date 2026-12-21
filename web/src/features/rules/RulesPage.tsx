import { ChevronRight, ListChecks } from "lucide-react";
import { useCallback, useMemo, type ReactNode } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { CodeBlock } from "../../components/CodeBlock";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { DEFAULT_STATE } from "../analytics/state";
import {
  FfNumber,
  FfOwn,
  FfSwitch,
  FfSwitchRow,
  FfText,
  FfTextarea,
  FieldNote,
  FleetSaveBar,
  FleetScope,
  FleetStale,
  ownSwitch,
  useFleetForm,
} from "../fleet/FleetForm";
import { InstanceProvider, useInstance } from "../fleet/instance";
import { selectionRef, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { hostsQuery, type Host } from "../hosts/api";
import { requestsHref } from "../threats/api";
import { saveScannerSettings, type ScannerSettings, type ScannerSettingsInput } from "../scanner/api";
import { parsePatternLines } from "../scanner/patterns";
import { setRuleOverridesOn, useFleetRules, useScannerRules, type RulesView } from "./api";
import { AppSecHosts } from "./AppSecHosts";
import { ruleDefaults as defaults } from "./compare";
import { HoneypotList } from "./HoneypotCard";
import { HoneypotStatsCard } from "./HoneypotStatsCard";
import { RulesInstances } from "./Instances";
import { countParts, floodText, requestRateText, ruleHitCond, ruleSentence, ruleTitle, type RuleId } from "./model";
import { LimitsTable, OverrideButton, RuleCard, type LimitRow } from "./RuleCard";
import { ResponsesTab } from "./ResponsesTab";
import { RuleSharing } from "./Sharing";
import { FLEET_TABS, FORM_TABS, rulesTabNames, tabOfField, tabOfHash, type RulesTab } from "./tabs";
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

/** A whole number from min to max, else the message. */
function intIn(min: number, max: number) {
  return (v: number) => (Number.isInteger(v) && v >= min && v <= max ? undefined : `Enter a whole number from ${min.toLocaleString("en-GB")} to ${max.toLocaleString("en-GB")}.`);
}

/** Empty (off) or a whole number from min to max. */
function optionalIn(min: number, max: number) {
  return (v: string) => (v.trim() === "" ? undefined : intIn(min, max)(Number(v)));
}

/** The switch of each rule in the form values; an instance that turned the rule off shows it off. */
const ruleToggle: Record<RuleId, keyof Values> = {
  attack_paths: "builtin_patterns",
  many_404s: "nf_on",
  host_sweep: "hs_on",
  default_server: "ds_on",
  no_user_agent: "nu_on",
  user_agents: "ua_on",
  honeypot: "hp_on",
  request_rate: "rr_on",
  rate_limit: "rl_on",
};

/** Whether the instance uses the rules its controller shares (they are changed on the controller). */
const follows = (s: ScannerSettings) => s.fleet_rules != null;

/**
 * The form values of an instance: its own rules, or the shared rules with the rules it turned off shown off (the
 * other values of such a rule stay the shared ones, so they do not count as different).
 */
function valuesOf(s: ScannerSettings): Values {
  if (!s.fleet_rules) return toValues(ownRules(s), s.never_block_private);
  const v = toValues(s.fleet_rules, s.never_block_private);
  for (const id of s.rule_overrides ?? []) {
    const k = ruleToggle[id as RuleId];
    if (k) (v as Record<string, unknown>)[k] = false;
  }
  return v;
}

const validate = {
  threshold: intIn(1, 1000),
  window_minutes: intIn(1, 60),
  block_minutes: intIn(1, 43200),
  nf: intIn(20, 10000),
  hs_hosts: intIn(3, 64),
  hs_window: intIn(1, 60),
  rr_rate: intIn(1, 10000),
  rr_burst: intIn(0, 100000),
  rr_upstream: optionalIn(1, 10000),
  rr_conn: optionalIn(1, 10000),
  tot_rate: intIn(1, 10000),
  tot_burst: intIn(0, 100000),
  rl_threshold: intIn(50, 100000),
  custom: (v: string) => {
    const p = parsePatternLines(v);
    if (p.errors.length > 0) return p.errors.map((e) => `Line ${e.line}: ${e.message}`).join("; ");
    return p.patterns.length > 100 ? "Use at most 100 patterns." : undefined;
  },
};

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

type FormProps = {
  /** The rules view of the current instance (one instance only: overrides, "off on this instance"). */
  view: RulesView | undefined;
  counts: Counters;
  limits: LimitRow[];
  honeypots: Tagged<RulesView>[];
  showInstance: boolean;
  canWrite: boolean;
  /** The open tab; the form keeps every form tab mounted and shows the open one. */
  tab: RulesTab;
  onTab: (t: RulesTab) => void;
};

/**
 * The rules form: of the current instance, or under All of every instance (one fleet form). An instance that uses
 * the shared rules is changed through its controller: the controller is saved first, the instance follows; a rule
 * switched on for all also ends "turned off on this instance" there. Never-block-private is each instance's own.
 */
function RulesForm({ view, counts, limits, honeypots, showInstance, canWrite, tab, onTab }: FormProps) {
  const fleet = useFleetInstances();
  const form = useFleetForm<ScannerSettings, Values>({
    op: "get-scanner-settings",
    queryKey: qk.scannerSettings,
    what: "Rules",
    toValues: valuesOf,
    own: ["never_block_private"],
    validate,
    write: async (ref, next, current, ctx) => {
      if (!follows(current)) {
        await saveScannerSettings(toBody(fromValues(next), next.never_block_private, current), ref);
        return;
      }
      const before = valuesOf(current);
      const ruleChanged = (Object.keys(next) as (keyof Values)[]).some((k) => k !== "never_block_private" && JSON.stringify(next[k]) !== JSON.stringify(before[k]));
      // Rule changes reach this instance through the shared rules of its controller (saved first).
      if (ruleChanged && (ctx.failed.has("local") || !rowIds.has("local"))) {
        throw new Error(`uses the rules shared by ${fleet.localName}; they were not saved there`);
      }
      if (next.never_block_private !== current.never_block_private) await saveScannerSettings(toBody(ownRules(current), next.never_block_private, current), ref);
      const off = current.rule_overrides ?? [];
      const keep = off.filter((id) => !(ruleToggle[id as RuleId] && next[ruleToggle[id as RuleId]] === true));
      if (keep.length !== off.length) await setRuleOverridesOn(ref, keep);
    },
  });
  const rowIds = new Set(form.rows.map((r) => r.id));
  const multi = form.scope.multi;
  const one = !multi ? form.rows[0] : undefined;
  // One instance that uses the shared rules: only never-block-private and "turn off on this instance".
  const managed = one !== undefined && follows(one.body);
  const locked = managed || !canWrite;
  const followers = form.rows.filter((r) => r.ref !== null && follows(r.body)).map((r) => r.name);
  const invalidNames = form.rows.filter((r) => r.body.stored_invalid).map((r) => r.name);
  const overrides = view?.overrides ?? [];
  const offHere = new Set(!multi ? (view?.rules ?? []).filter((r) => r.off_here).map((r) => r.id) : []);
  const builtinPatterns = form.rows[0]?.body.builtin ?? [];
  const builtinUA = form.rows[0]?.body.builtin_user_agents ?? [];
  const f = form.field;
  const num = (k: keyof Values) => f(k as "threshold");
  const shown = <K extends keyof Values>(k: K, fallback: Values[K]) => f(k).value ?? fallback;
  const errorTabs = FORM_TABS.filter((t) => t !== tab && (Object.keys(validate) as (keyof Values)[]).some((k) => tabOfField(k) === t && f(k).error));

  const counter = (id: RuleId) => {
    const c = counts.items.get(id);
    return c ? <RuleCounter id={id} hits={c.hits} blocks={c.blocks} since={counts.since} /> : undefined;
  };
  const card = (id: RuleId, sentence: string, children?: ReactNode) => {
    const toggle = f(ruleToggle[id] as "hs_on");
    return (
      <RuleCard
        title={ruleTitle(id)}
        note={<FieldNote field={toggle} />}
        sentence={sentence}
        toggle={<FfSwitch field={toggle} label={ruleTitle(id)} />}
        counter={counter(id)}
        offHere={offHere.has(id)}
        override={managed && canWrite ? <OverrideButton id={id} overrides={overrides} /> : undefined}
        locked={locked}
      >
        {children}
      </RuleCard>
    );
  };

  if (form.query.isPending) return FORM_TABS.includes(tab) ? <Skeleton className="h-96" /> : null;
  if (form.query.isError) return FORM_TABS.includes(tab) ? <ProblemAlert problem={toProblem(form.query.error)} /> : null;
  return (
    <form
      noValidate
      onSubmit={(e) => e.preventDefault()}
      // Enter in a table search box (honeypots, limited hosts) must not save the rules.
      onKeyDown={(e) => {
        if (e.key === "Enter" && (e.target as HTMLElement).getAttribute("type") === "search") e.preventDefault();
      }}
      className="space-y-5"
      hidden={!FORM_TABS.includes(tab)}
    >
      <FleetScope form={form}>
        {multi && followers.length > 0 && (
          <p className="text-muted">
            {followers.join(", ")} {followers.length === 1 ? "follows" : "follow"} {fleet.localName} (shared): rule changes are saved on {fleet.localName}{" "}
            and reach {followers.length === 1 ? "it" : "them"} through the shared rules; a rule switched on also ends “turned off on this instance” there.
          </p>
        )}
      </FleetScope>
      {invalidNames.length > 0 && (
        <p role="alert" className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-sm">
          The stored scanner settings{multi ? ` of ${invalidNames.join(", ")}` : ""} were unreadable, so the scanner blocker is off there. The form shows the
          defaults: check them and save.
        </p>
      )}
      {managed && (
        <div role="note" className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px]">
          <Badge tone="accent">Shared by {view?.controller || "the controller"}</Badge>
          <span className="text-muted">These rules come from the fleet controller; change them there. You can turn single rules off on this instance.</span>
        </div>
      )}
      <FleetStale form={form} what="configuration" />
      <div className="space-y-5" hidden={tab !== "blocking"}>
        <Card>
          <CardHeader title="Thresholds" description="How the hits of the rules below turn into a block. Hits of all rules count together." />
          <CardContent className="space-y-5">
            <fieldset disabled={locked} className="min-w-0 space-y-5">
              <FfSwitchRow
                field={f("enabled")}
                label="Block scanners automatically"
                help="An address with enough hits within the window is blocked on all hosts except the admin host. Off: nothing is blocked automatically; blocks by hand still work."
              />
              <div className="grid gap-5 sm:grid-cols-3">
                <FfNumber field={num("threshold")} label="Threshold" required help="Hits in the window that block an address (1 to 1,000)." min={1} max={1000} />
                <FfNumber field={num("window_minutes")} label="Window" required help="Minutes (1 to 60)." min={1} max={60} unit="min" />
                <FfNumber field={num("block_minutes")} label="Block duration" required help="Minutes (1 to 43,200 = 30 days)." min={1} max={43200} unit="min" />
              </div>
              <FfSwitchRow field={f("escalate")} label="Longer blocks for repeat offenders" help="Each new automatic block of the same address in 30 days lasts twice as long, up to 30 days." />
              <FfSwitchRow
                field={f("ipv6_64")}
                label="Block the whole IPv6 /64"
                help="An automatic block of an IPv6 address covers its /64, because one client usually owns a whole /64. If the /64 holds a never-blocked address, only the address is blocked. Such a block reloads nginx, at most once a minute."
              />
            </fieldset>
            <fieldset disabled={!canWrite} className="min-w-0">
              <FfOwn
                own={form.own("never_block_private")}
                label="Never block private addresses"
                help="Addresses of your own networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, link-local, IPv6 ULA and 100.64.0.0/10) are never blocked or limited. Turn this off only when npme sees the real client addresses. This setting is each instance's own, also while the rules are shared."
                control={ownSwitch}
              />
            </fieldset>
          </CardContent>
        </Card>
        {card(
          "host_sweep",
          ruleSentence("host_sweep", { hosts: shown("hs_hosts", 0), window: shown("hs_window", 0), fleet: fleet.isController || followers.length > 0 || managed }),
          <div className="grid gap-5 sm:grid-cols-2">
            <FfNumber field={num("hs_hosts")} label="Different domains" required help="3 to 64." min={3} max={64} />
            <FfNumber field={num("hs_window")} label="Within" required help="Minutes (1 to 60)." min={1} max={60} unit="min" />
          </div>,
        )}
        {card("default_server", ruleSentence("default_server", {}))}
        {card("no_user_agent", ruleSentence("no_user_agent", {}))}
        {card(
          "attack_paths",
          ruleSentence("attack_paths", {}),
          <>
            <details className="group">
              <summary className="inline-flex cursor-pointer items-center gap-1 text-[13px] font-medium text-accent hover:underline">
                <ChevronRight className="size-3.5 transition-transform group-open:rotate-90" aria-hidden />
                Show the {builtinPatterns.length} built-in paths
              </summary>
              <CodeBlock text={builtinPatterns.join("\n")} className="mt-2" />
            </details>
            <p className="text-[13px] text-muted">The switch turns the built-in paths on or off; your own paths below always count.</p>
            <FfTextarea
              field={f("custom")}
              label="Own paths"
              mono
              rows={4}
              placeholder="/backup.zip"
              format={(v) => parsePatternLines(v).patterns.join(", ") || "none"}
              help="One per line, at most 100. /a matches the path exactly, /a* paths that start with /a, *a paths that end with a, *a* paths that contain a."
            />
          </>,
        )}
        {card(
          "many_404s",
          ruleSentence("many_404s", { notFound: shown("nf", 0) }),
          form.some("nf_on", (on) => on) && (
            <FfNumber field={num("nf")} label="404 answers" required help="In the window of the thresholds (20 to 10,000)." min={20} max={10000} />
          ),
        )}
      </div>
      <div className="space-y-5" hidden={tab !== "user_agents"}>
        {card(
          "user_agents",
          ruleSentence("user_agents", {}),
          <UserAgentsSettings off={f("ua_off")} ban={f("ua_ban")} custom={f("ua_custom")} builtins={builtinUA} disabled={locked} />,
        )}
      </div>
      <div className="space-y-5" hidden={tab !== "honeypot"}>
        {card("honeypot", ruleSentence("honeypot", {}), <HoneypotList views={honeypots} showInstance={showInstance} />)}
      </div>
      <div className="space-y-5" hidden={tab !== "dos"}>
        {card(
          "request_rate",
          requestRateText(shown("rr_rate", 0), shown("rr_burst", 0)),
          <>
            <p className="text-[13px] text-muted">
              These are the defaults of every proxy, site and app host. Each host can inherit them, turn them off or set its own values (host form → DoS
              protection).
            </p>
            <div className="grid gap-5 sm:grid-cols-2">
              <FfNumber field={num("rr_rate")} label="Requests per second" required help="Per address and host (1 to 10,000)." min={1} max={10000} />
              <FfNumber field={num("rr_burst")} label="Burst" required help="Requests above the rate at once (0 to 100,000)." min={0} max={100000} />
              <FfText
                field={f("rr_upstream")}
                label="Protect the upstream: at most N requests at the same time"
                type="number"
                placeholder="off"
                inputClassName="sm:max-w-40"
                format={(v) => v || "off"}
                help="Per proxy and app host; above it nginx answers 503. Empty = off. For example 20 for a PHP host."
              />
              <FfText
                field={f("rr_conn")}
                label="Concurrent connections per address"
                type="number"
                placeholder="off"
                inputClassName="sm:max-w-40"
                format={(v) => v || "off"}
                help="Per host; above it nginx answers 503. Empty = off."
              />
            </div>
            <FfSwitchRow field={f("tot_on")} label="Total per address across all hosts" help="Also limits a client that spreads its requests over many hosts." />
            {form.some("tot_on", (on) => on) && (
              <div className="grid gap-5 sm:grid-cols-2">
                <FfNumber field={num("tot_rate")} label="Total requests per second" required help="1 to 10,000." min={1} max={10000} />
                <FfNumber field={num("tot_burst")} label="Total burst" required help="0 to 100,000." min={0} max={100000} />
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
          floodText(shown("rl_threshold", 0)),
          <>
            <FfNumber field={num("rl_threshold")} label="429 answers in one minute" required help="50 to 100,000. Answers 503 of a connection limit never count." min={50} max={100000} />
            <div>
              <h3 className="mb-2 text-sm font-medium">Hosts with 429 answers</h3>
              <LimitsTable rows={limits} showInstance={showInstance} only="rate" />
            </div>
          </>,
        )}
      </div>

      {errorTabs.length > 0 && (
        <p role="alert" className="text-[13px] text-danger">
          Check the fields on{" "}
          {errorTabs.map((t, i) => (
            <span key={t}>
              {i > 0 && ", "}
              <button type="button" className="font-medium underline underline-offset-2" onClick={() => onTab(t)}>
                {rulesTabNames[t]}
              </button>
            </span>
          ))}
          .
        </p>
      )}
      <div className="sticky bottom-0 z-10 -mx-4 border-t border-line bg-canvas/95 px-4 py-3 backdrop-blur sm:mx-0 sm:rounded-xl sm:border sm:bg-surface/95">
        <FleetSaveBar
          form={form}
          label="Save rules"
          readOnly={!canWrite}
          readOnlyText="You can see these rules, but changing them needs the settings:write permission."
          canSaveClean={invalidNames.length > 0}
          fields={[]}
        />
      </div>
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
 * The rules form with the views its counters, limits and honeypots come from (under All every instance's; default
 * this instance's own).
 */
function RulesEditor({ tab, onTab, all, views: fleetViews }: { tab: RulesTab; onTab: (t: RulesTab) => void; all: boolean; views?: Tagged<RulesView>[] }) {
  const can = useCan();
  const inst = useInstance();
  const fleet = useFleetInstances();
  const rules = useScannerRules(!all);
  const { query: hostList } = useMergedList({ op: "list-hosts", local: hostsQuery, pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [], enabled: can("hosts:read") });
  const names = useMemo(() => (hostList.data ? new Map(hostList.data.map((h) => [`${h._instance ?? "local"}:${h.id}`, h.name])) : null), [hostList.data]);
  const views: Tagged<RulesView>[] = useMemo(() => {
    if (fleetViews) return fleetViews;
    return rules.data ? [{ ...rules.data, _instance: inst, _instanceName: fleet.nameOf(inst) }] : [];
  }, [fleetViews, rules.data, inst, fleet]);
  const counts = useMemo(() => counters(views), [views]);
  const limits = useMemo(() => limitRows(views, names), [views, names]);
  return (
    <RulesForm
      key={inst ?? "local"}
      view={all ? undefined : rules.data}
      counts={counts}
      limits={limits}
      honeypots={views}
      showInstance={all}
      canWrite={can("settings:write", "*")}
      tab={tab}
      onTab={onTab}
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

function Rules({ all }: { all: boolean }) {
  const can = useCan();
  const allowed = can("logs:read", "*");
  const fleetRules = useFleetRules(allowed && all);
  const views = useMemo(() => fleetRules.query.data ?? [], [fleetRules.query.data]);
  const [tab, setTab] = useRulesTab(all);
  const tabs = (Object.keys(rulesTabNames) as RulesTab[]).filter((t) => all || !FLEET_TABS.includes(t));

  const header = <PageHeader title="Rules" description="When npme blocks or limits an address. Hits of the rules count toward the threshold; a block applies on all hosts except the admin host." />;
  if (!allowed) {
    return (
      <>
        {header}
        <EmptyState icon={<ListChecks />} title="No access to the rules" description="Your account or token needs the logs:read permission on all resources." />
      </>
    );
  }
  return (
    <>
      {header}
      <div className="space-y-5">
        <TabBar tab={tab} tabs={tabs} onTab={setTab} label="Rules sections" />
        <RulesEditor tab={tab} onTab={setTab} all={all} views={all ? views : undefined} />
        {tab === "honeypot" && <HoneypotStatsCard showInstance={all} />}
        {tab === "responses" && <ResponsesTab />}
        {tab === "appsec" && <AppSecHosts showInstance={all} />}
        {tab === "instances" && all && (
          <RulesInstances views={views} instances={fleetRules.instances} pending={fleetRules.query.isPending} />
        )}
        {tab === "sharing" && all && <RuleSharing views={views} />}
      </div>
    </>
  );
}
