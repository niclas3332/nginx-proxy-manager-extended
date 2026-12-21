// The DNS records of a host in the host form: for every domain in a zone used for DNS management (on any instance of
// the fleet), npme plans "create record → address" / "update record to address" with a Cloudflare proxy switch and
// applies it after the host is saved (applyHostDNS). Records npme did not create are changed only when the user ticks
// "Replace"; Cloudflare Tunnel records never.
import { useQueries, useQuery } from "@tanstack/react-query";
import { CircleAlert, CircleCheck, CircleDashed, Cloud, LoaderCircle } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import { clientFor, unwrap } from "../../api/client";
import { Checkbox } from "../../components/ui/checkbox";
import { Select } from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { syncHostDNS, useDNSRecords, useDNSZones, zoneOf, type DNSHostChange, type DNSRecord } from "../dns/api";
import { ikey, useInstance, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, type Tagged } from "../fleet/lists";
import { publicAddrs } from "./dnsHint";
import type { HostFormApi } from "./sections/fields";

type Opts = { proxied?: boolean; replace?: boolean };

/** What runs after the host is saved, per form (set by the mounted HostDNSRecords). */
const appliers = new WeakMap<object, (hostId: string) => Promise<void>>();

/** Applies the DNS records planned in the form after the host was saved (nothing when DNS management is off). */
export function applyHostDNS(form: HostFormApi, hostId: string): Promise<void> {
  const run = appliers.get(form.control);
  return run ? run(hostId) : Promise.resolve();
}

const instKey = (ref: InstanceRef) => ref ?? "local";

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

function ChangeLine({
  c,
  addr,
  opts,
  setOpts,
  disabled,
}: {
  c: DNSHostChange | undefined;
  addr: string;
  opts: Opts;
  setOpts: (o: Opts) => void;
  disabled: boolean;
}) {
  const id = useId();
  if (!c) return null;
  const proxied = opts.proxied ?? false;
  let tone: "ok" | "warn" | "muted" = "muted";
  let text: string;
  switch (c.action) {
    case "create":
      tone = "ok";
      text = `Create ${c.type} record → ${addr}`;
      break;
    case "update":
      tone = "ok";
      text = opts.replace
        ? `Replace the existing record with ${addr}`
        : c.record?.content === addr
          ? "Update the record (Cloudflare proxy)"
          : `Update record to ${addr}`;
      break;
    case "unchanged":
      tone = "ok";
      text = "DNS record is up to date";
      break;
    case "skip":
      tone = "warn";
      text =
        c.reason === "tunnel"
          ? "This name is served by a Cloudflare Tunnel — npme leaves it alone"
          : c.reason === "other_host"
            ? `Another host's record points to ${c.record?.content ?? "?"}`
            : c.reason === "foreign"
              ? `A ${c.record?.type ?? ""} record npme did not create points to ${c.record?.content ?? "?"}`
              : "";
      break;
    default:
      text = "";
  }
  if (!text) return null;
  const Icon = tone === "ok" ? CircleCheck : tone === "warn" ? CircleAlert : CircleDashed;
  const canReplace = c.action === "skip" && (c.reason === "foreign" || c.reason === "other_host");
  const canProxy = c.action !== "skip" || (canReplace && opts.replace);
  return (
    <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
      <span className="inline-flex items-center gap-1.5">
        <Icon className={cn("size-3.5 shrink-0", tone === "ok" ? "text-ok" : tone === "warn" ? "text-warn" : "text-muted")} aria-hidden />
        <span className="text-muted">DNS: {text}</span>
      </span>
      {(canReplace || opts.replace) && (
        <span className="inline-flex items-center gap-1.5">
          <Checkbox id={`${id}-r`} checked={opts.replace ?? false} disabled={disabled} onCheckedChange={(v) => setOpts({ ...opts, replace: v === true })} />
          <label htmlFor={`${id}-r`}>Replace it with {addr}</label>
        </span>
      )}
      {canProxy && (
        <span className="inline-flex items-center gap-1.5">
          <Switch id={`${id}-p`} checked={proxied} disabled={disabled} onCheckedChange={(v) => setOpts({ ...opts, proxied: v })} />
          <label htmlFor={`${id}-p`}>Proxied by Cloudflare</label>
        </span>
      )}
    </span>
  );
}

/** Mounted below the domain hint of the host form; hostId is the saved host (undefined for a new one). */
export function HostDNSRecords({ form, hostId }: { form: HostFormApi; hostId?: string }) {
  const inst = useInstance();
  const can = useCan();
  const fleet = useFleetInstances();
  const allowed = can("certs:read", "*");
  const canWrite = can("certs:write", "*");
  const zonesQ = useDNSZones({ selection: "all", enabled: allowed });
  const recsQ = useDNSRecords({ selection: "all", enabled: allowed });

  // Zones of every instance; a zone several instances reach is handled by the host's own instance when it is one.
  const zones = useMemo(() => {
    const parts = [...(zonesQ.query.data ?? [])].sort((a, b) => Number(b._instance === inst) - Number(a._instance === inst));
    const seen = new Map<string, { id: string; name: string; instance: InstanceRef }>();
    for (const p of parts) for (const z of p.zones ?? []) if (!seen.has(z.id)) seen.set(z.id, { id: z.id, name: z.name, instance: p._instance });
    return [...seen.values()];
  }, [zonesQ.query.data, inst]);

  const watched = form.watch("domains");
  const names = useDebounced(
    useMemo(() => [...new Set((watched ?? []).map((d) => d.trim().toLowerCase().replace(/\.$/, "")).filter(Boolean))].slice(0, 20), [watched]),
    700,
  );

  // The address the records point to: the public addresses of the instance that serves the host (same query as the
  // domain hint) and what the controller knows of it.
  const remote = inst === null ? undefined : fleet.find(inst)?.addresses;
  const own = useQuery({
    queryKey: ikey(inst, ["system", "public-addresses"]),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/system/public-addresses")),
    staleTime: 60_000,
    retry: false,
    enabled: allowed,
  });
  const targets = publicAddrs(
    (own.data?.addresses ?? []).map((a) => a.addr),
    remote ? [remote.peer] : [],
    remote?.url,
  );
  const [chosen, setChosen] = useState("");
  const addr = targets.includes(chosen) ? chosen : (targets[0] ?? "");

  const records = useMemo(
    () => (recsQ.query.data ?? []).flatMap((p) => (p.records ?? []).map((r) => ({ ...r, _instance: p._instance, _instanceName: p._instanceName }) as Tagged<DNSRecord>)),
    [recsQ.query.data],
  );
  const [opts, setOptsState] = useState<Record<string, Opts>>({});
  // proxied of a domain: what the user chose, else the record that is there now (npme's own first), else off
  const optsOf = (d: string): Opts => {
    const o = opts[d] ?? {};
    if (o.proxied !== undefined) return o;
    const at = records.filter((r) => r.name === d && (r.type === "A" || r.type === "AAAA"));
    const mine = at.find((r) => hostId && r.host_id === hostId) ?? at[0];
    return { ...o, proxied: mine?.proxied ?? false };
  };

  // Domains per instance that holds their zone.
  const groups = useMemo(() => {
    const m = new Map<string, { ref: InstanceRef; domains: string[] }>();
    for (const d of names) {
      const z = zoneOf(d, zones);
      if (!z) continue;
      const k = instKey(z.instance);
      if (!m.has(k)) m.set(k, { ref: z.instance, domains: [] });
      m.get(k)!.domains.push(d);
    }
    return [...m.values()];
  }, [names, zones]);
  const managed = groups.length > 0;
  const [manageChoice, setManage] = useState<boolean | null>(null);
  const manage = manageChoice ?? managed;
  const hostInstance = inst ?? "local";

  const body = (domains: string[], id: string | undefined) => ({
    host_id: id,
    host_instance: hostInstance,
    records: domains.map((d) => {
      const o = optsOf(d);
      return { domain: d, content: addr, proxied: o.proxied ?? false, replace: o.replace ?? false };
    }),
  });

  const plans = useQueries({
    queries: groups.map((g) => {
      const b = body(g.domains, hostId);
      return {
        queryKey: ["dns", "host-plan", instKey(g.ref), b],
        queryFn: () => syncHostDNS(g.ref, b, true),
        enabled: manage && allowed,
        staleTime: 15_000,
        retry: false,
      };
    }),
  });
  const byDomain = new Map<string, DNSHostChange>();
  for (const p of plans) for (const c of p.data ?? []) if (c.action !== "delete") byDomain.set(c.domain, c);
  const planError = plans.find((p) => p.isError)?.error;

  // The applier reads the latest state through a ref (the form calls it after the save).
  const latest = useRef({ manage, groups, body, zonesInst: [] as InstanceRef[], addr });
  const zonesInst = (zonesQ.query.data ?? []).filter((p) => (p.zones ?? []).length > 0).map((p) => p._instance);
  useEffect(() => {
    latest.current = { manage, groups, body, zonesInst, addr };
  });
  useEffect(() => {
    const key = form.control;
    appliers.set(key, async (id: string) => {
      const s = latest.current;
      if (!s.manage || !canWrite) return;
      if (!s.addr) {
        if (s.groups.length > 0) toast({ title: "DNS records not changed", description: "npme knows no public address of this instance.", tone: "danger" });
        return;
      }
      // Every instance with zones gets the wanted records of its zones and deletes the host's other records there
      // (prune), so a removed domain loses its record; instances without a domain of the host only prune an existing host.
      const refs = new Map<string, InstanceRef>();
      for (const g of s.groups) refs.set(instKey(g.ref), g.ref);
      if (hostId) for (const r of s.zonesInst) refs.set(instKey(r), r);
      let made = 0;
      let changed = 0;
      let removed = 0;
      const errors: string[] = [];
      await Promise.all(
        [...refs.values()].map(async (ref) => {
          const g = s.groups.find((x) => x.ref === ref);
          try {
            const out = await syncHostDNS(ref, { ...s.body(g?.domains ?? [], id), prune: true }, false);
            for (const c of out) {
              if (c.action === "create") made++;
              else if (c.action === "update") changed++;
              else if (c.action === "delete") removed++;
            }
          } catch (e) {
            const p = toProblem(e);
            errors.push([p.detail, p.hint].filter(Boolean).join(" "));
          }
        }),
      );
      if (made + changed + removed > 0) {
        const parts = [made && `${made} created`, changed && `${changed} updated`, removed && `${removed} deleted`].filter(Boolean);
        toast({ title: "DNS records", description: parts.join(", ") });
      }
      if (errors.length > 0) toast({ title: "DNS records not changed", description: errors.join(" "), tone: "danger" });
    });
    return () => {
      appliers.delete(key);
    };
  }, [form.control, hostId, canWrite]);

  const manageId = useId();
  if (!allowed || !managed || names.length === 0) return null;
  return (
    <div className="space-y-2 rounded-lg border border-line bg-raised/40 px-3.5 py-2.5 text-[13px]" aria-live="polite">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Cloud className="size-4 shrink-0 text-accent" aria-hidden />
        <Checkbox id={manageId} checked={manage} disabled={!canWrite} onCheckedChange={(v) => setManage(v === true)} />
        <label htmlFor={manageId} className="font-medium">
          Manage DNS records for this host
        </label>
        {manage && targets.length > 1 && (
          <Select
            value={addr}
            onValueChange={setChosen}
            options={targets.map((t) => ({ value: t, label: t }))}
            aria-label="Address the records point to"
            className="h-8 w-auto min-w-40"
          />
        )}
        <Link to="/dns" className="text-accent hover:underline">
          DNS records
        </Link>
      </div>
      {!canWrite && <p className="text-muted">Changing DNS records needs the certs:write permission.</p>}
      {manage && !addr && !own.isPending && <p className="text-warn">npme knows no public address of this instance, so it cannot set the records.</p>}
      {manage && (
        <ul className="space-y-1">
          {names.map((d) => {
            const z = zoneOf(d, zones);
            if (!z) return null;
            const c = byDomain.get(d);
            return (
              <li key={d} className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="font-mono wrap-anywhere">{d}</span>
                {c ? (
                  <ChangeLine c={c} addr={addr} opts={optsOf(d)} setOpts={(o) => setOptsState((s) => ({ ...s, [d]: o }))} disabled={!canWrite} />
                ) : planError ? (
                  <span className="text-danger">{toProblem(planError).detail}</span>
                ) : (
                  <LoaderCircle className="size-3.5 animate-spin text-muted" aria-label="Planning" />
                )}
              </li>
            );
          })}
        </ul>
      )}
      {manage && <p className="text-xs text-muted">Applied when you save the host.</p>}
    </div>
  );
}
