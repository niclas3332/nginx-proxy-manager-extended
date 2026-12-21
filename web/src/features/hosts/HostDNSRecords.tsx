// The DNS records of a host in the host form: for every domain in a zone of the host's instance used for DNS
// management, npme plans "create record → address" / "update record to address" with a Cloudflare proxy switch. The
// save sends it as the host's dns field (hostDNSInput), so the host save runs the record sync on the server, the same
// path as REST and MCP. Records npme did not create are changed only when the user ticks "Replace"; Cloudflare Tunnel
// records never.
import { useQuery } from "@tanstack/react-query";
import { CircleAlert, CircleCheck, CircleDashed, Cloud, LoaderCircle } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import { clientFor, unwrap } from "../../api/client";
import { Checkbox } from "../../components/ui/checkbox";
import { Select } from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { cn } from "../../lib/cn";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import type { components } from "../../api/schema";
import { syncHostDNS, useDNSZones, zoneOf, type DNSHostChange } from "../dns/api";
import { ikey, useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import { publicAddrs } from "./dnsHint";
import type { HostFormApi } from "./sections/fields";

type Opts = { proxied?: boolean; replace?: boolean };

export type HostDNSInput = components["schemas"]["HostDNSBody"];

/** The dns field of the save, per form (registered by the mounted HostDNSRecords). */
const inputs = new WeakMap<object, () => HostDNSInput | undefined>();

/** The dns field for the host save: undefined (no DNS change) unless the form manages the host's records. */
export function hostDNSInput(form: HostFormApi): HostDNSInput | undefined {
  return inputs.get(form.control)?.();
}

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
  const proxied = opts.proxied ?? c.record?.proxied ?? false;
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
        : c.record?.content === addr || !addr
          ? "Update the record (Cloudflare proxy)"
          : `Update record to ${addr}`;
      break;
    case "unchanged":
      tone = "ok";
      text = "DNS record is up to date";
      break;
    case "delete":
      text = "Delete npme's record (the domain was removed)";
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
  const canProxy = (c.action !== "skip" && c.action !== "delete") || (canReplace && opts.replace);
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

  // The host's instance keeps its records with its own credentials; zones only other instances reach get a hint.
  const { own: ownZones, other: otherZones } = useMemo(() => {
    const own: { id: string; name: string; instanceName: string }[] = [];
    const other: { id: string; name: string; instanceName: string }[] = [];
    for (const p of zonesQ.query.data ?? [])
      for (const z of p.zones ?? []) (p._instance === inst ? own : other).push({ id: z.id, name: z.name, instanceName: p._instanceName });
    return { own, other };
  }, [zonesQ.query.data, inst]);

  const watched = form.watch("domains");
  const names = useDebounced(
    useMemo(() => [...new Set((watched ?? []).map((d) => d.trim().toLowerCase().replace(/\.$/, "")).filter(Boolean))].slice(0, 20), [watched]),
    700,
  );

  // The address the records point to: the public addresses of the instance that serves the host (same query as the
  // domain hint) and what the controller knows of it.
  const remote = inst === null ? undefined : fleet.find(inst)?.addresses;
  const ownAddrs = useQuery({
    queryKey: ikey(inst, ["system", "public-addresses"]),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/system/public-addresses")),
    staleTime: 60_000,
    retry: false,
    enabled: allowed,
  });
  const targets = publicAddrs(
    (ownAddrs.data?.addresses ?? []).map((a) => a.addr),
    remote ? [remote.peer] : [],
    remote?.url,
  );
  const [chosen, setChosen] = useState("");
  const addr = targets.includes(chosen) ? chosen : (targets[0] ?? "");

  const [opts, setOptsState] = useState<Record<string, Opts>>({});
  const managed = names.some((d) => zoneOf(d, ownZones));
  const [manageChoice, setManage] = useState<boolean | null>(null);
  const manage = manageChoice ?? managed;

  // What the save sends: proxied only where the user switched it (else the record keeps its setting).
  const input: HostDNSInput | undefined =
    canWrite && manage && managed
      ? {
          manage: true,
          ...(addr ? { address: addr } : {}),
          domains: Object.entries(opts)
            .filter(([d]) => names.includes(d))
            .map(([domain, o]) => ({ domain, ...(o.proxied !== undefined ? { proxied: o.proxied } : {}), replace: o.replace ?? false })),
        }
      : undefined;

  // The plan: the same sync as the save, as a dry run on the host's instance.
  const plan = useQuery({
    queryKey: ikey(inst, ["dns", "host-plan", hostId ?? "", names, input]),
    queryFn: () =>
      syncHostDNS(
        inst,
        {
          host_id: hostId,
          records: names.map((d) => ({
            domain: d,
            ...(addr ? { content: addr } : {}),
            ...(opts[d]?.proxied !== undefined ? { proxied: opts[d].proxied } : {}),
            replace: opts[d]?.replace ?? false,
          })),
          prune: hostId !== undefined,
        },
        true,
      ),
    enabled: input !== undefined,
    staleTime: 15_000,
    retry: false,
  });
  const byDomain = new Map<string, DNSHostChange>();
  for (const c of plan.data ?? []) if (c.action !== "delete") byDomain.set(c.domain, c);
  const deletes = (plan.data ?? []).filter((c) => c.action === "delete");

  const latest = useRef(input);
  useEffect(() => {
    latest.current = input;
  });
  useEffect(() => {
    const key = form.control;
    inputs.set(key, () => latest.current);
    return () => {
      inputs.delete(key);
    };
  }, [form.control]);

  const manageId = useId();
  if (!allowed || names.length === 0) return null;
  if (!managed) {
    const elsewhere = names.map((d) => [d, zoneOf(d, otherZones)] as const).filter(([, z]) => z);
    if (elsewhere.length === 0) return null;
    return (
      <p className="flex items-start gap-2 rounded-lg border border-line bg-raised/40 px-3.5 py-2.5 text-[13px] text-muted">
        <Cloud className="mt-0.5 size-4 shrink-0" aria-hidden />
        <span>
          {elsewhere.map(([d, z]) => `${d} is in the zone ${z!.name}, which ${z!.instanceName} manages`).join("; ")}. npme keeps a host&apos;s records with
          the DNS credentials of the host&apos;s own instance: switch on DNS management for a Cloudflare credential there (on the{" "}
          <Link to="/dns" className="text-accent hover:underline">
            DNS
          </Link>{" "}
          page).
        </span>
      </p>
    );
  }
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
      {manage && canWrite && !addr && !ownAddrs.isPending && (
        <p className="text-warn">npme knows no public address of this instance, so it cannot set the records.</p>
      )}
      {manage && canWrite && (
        <ul className="space-y-1">
          {names.map((d) => {
            if (!zoneOf(d, ownZones)) return null;
            const c = byDomain.get(d);
            return (
              <li key={d} className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="font-mono wrap-anywhere">{d}</span>
                {c ? (
                  <ChangeLine c={c} addr={addr} opts={opts[d] ?? {}} setOpts={(o) => setOptsState((s) => ({ ...s, [d]: o }))} disabled={!canWrite} />
                ) : plan.isError ? (
                  <span className="text-danger">{toProblem(plan.error).detail}</span>
                ) : (
                  <LoaderCircle className="size-3.5 animate-spin text-muted" aria-label="Planning" />
                )}
              </li>
            );
          })}
          {deletes.map((c) => (
            <li key={`del-${c.domain}-${c.type}`} className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="font-mono wrap-anywhere">{c.domain}</span>
              <ChangeLine c={c} addr={addr} opts={{}} setOpts={() => {}} disabled />
            </li>
          ))}
        </ul>
      )}
      {manage && canWrite && <p className="text-xs text-muted">Applied when you save the host.</p>}
    </div>
  );
}
