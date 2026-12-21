// The DNS records of a host in the host form: for every domain in a zone of the host's instance used for DNS
// management, npme plans "create record → address" / "update record to address" with a Cloudflare proxy switch. The
// save sends it as the host's dns field (hostDNSForSave), so the host save runs the record sync on the server, the
// same path as REST and MCP. When only the controller manages the zone, the save first shares the controller's
// credential with the host's instance and links its copy (no detour). Records npme did not create are changed only
// when the user ticks "Replace"; Cloudflare Tunnel records never. The zones of the host's instance are asked on that
// instance (like the plan and the save), never picked out of the fleet list, and the box shows always (also before a
// domain is typed) with one line for every domain it cannot manage and why.
import { useQuery } from "@tanstack/react-query";
import { CircleAlert, CircleCheck, CircleDashed, Cloud, LoaderCircle, RotateCw } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { clientFor, unwrap } from "../../api/client";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { Switch } from "../../components/ui/switch";
import { cn } from "../../lib/cn";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import type { components } from "../../api/schema";
import { toast } from "../../components/ui/toast";
import { refreshDNS, syncHostDNS, useDNSZones, type DNSHostChange } from "../dns/api";
import { fleetValue } from "../fleet/fleetPick";
import { useFleetResolve } from "../fleet/useFleetPick";
import { ikey, useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import { useNetworks } from "../networks/api";
import { lanAddrs, networkIsLocal, publicAddrs } from "./dnsHint";
import { boxState, fleetCheck, fleetZones, hostProxyState, noZoneReasons, type ZoneRef } from "./dnsZones";
import { useHostDNSCheck } from "./DomainTargetHint";
import type { HostFormApi } from "./sections/fields";

type Opts = { proxied?: boolean; replace?: boolean };

export type HostDNSInput = components["schemas"]["HostDNSBody"];

type Prepare = (dryRun: boolean, onProgress: (text: string | null) => void) => Promise<HostDNSInput | undefined>;

/** The save step of the form's DNS records, per form (registered by the mounted HostDNSRecords). */
const preparers = new WeakMap<object, Prepare>();

/**
 * The dns field of a host save: undefined (no DNS change) unless the form manages the host's records. A real save
 * first shares a controller credential the records need with the host's instance and links its copy (progress via
 * onProgress); a failed share is a toast and the host is saved without those records.
 */
export function hostDNSForSave(form: HostFormApi, dryRun: boolean, onProgress: (text: string | null) => void): Promise<HostDNSInput | undefined> {
  const run = preparers.get(form.control);
  return run ? run(dryRun, onProgress) : Promise.resolve(undefined);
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
  mayDelete,
  hostChoice,
}: {
  c: DNSHostChange | undefined;
  addr: string;
  opts: Opts;
  setOpts: (o: Opts) => void;
  disabled: boolean;
  /** certs:delete: replacing a record in the way removes the one that was there */
  mayDelete: boolean;
  /** the host's "Proxied by Cloudflare" choice (undefined = keep each record's setting) */
  hostChoice?: boolean;
}) {
  const id = useId();
  if (!c) return null;
  const proxied = opts.proxied ?? hostChoice ?? c.record?.proxied ?? false;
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
      text =
        c.reason === "points_already"
          ? `A record npme did not create already points to ${c.record?.content ?? addr} — nothing to change`
          : "DNS record is up to date";
      break;
    case "delete":
      text = "Delete npme's record (the domain was removed)";
      break;
    case "keep":
      tone = "warn";
      text = `npme's record stays (the domain was removed; deleting DNS records needs the certs:delete permission)`;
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
              : c.reason === "no_zone"
                ? "No zone of a Cloudflare credential used for DNS management holds this domain — npme cannot manage its record (or the proxy)"
                : `npme leaves this record alone${c.reason ? ` (${c.reason})` : ""}`;
      break;
    default:
      text = "";
  }
  if (!text) return null;
  const Icon = tone === "ok" ? CircleCheck : tone === "warn" ? CircleAlert : CircleDashed;
  const canReplace = mayDelete && c.action === "skip" && (c.reason === "foreign" || c.reason === "other_host");
  // a record that points to a private address (a host only for your network) is never proxied: Cloudflare cannot reach it
  const proxyOff = c.note === "proxy_off_private";
  const canProxy =
    !proxyOff && c.reason !== "points_already" && ((c.action !== "skip" && c.action !== "delete" && c.action !== "keep") || (canReplace && opts.replace));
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
      {proxyOff && c.action !== "delete" && c.action !== "keep" && (
        <span className="text-muted">Cloudflare proxy off: Cloudflare cannot reach an address in your network</span>
      )}
    </span>
  );
}

const noDomains: string[] = [];

const boxClass = "space-y-2 rounded-lg border border-line bg-raised/40 px-3.5 py-2.5 text-[13px]";

/** A line of the box for a domain npme cannot manage here (tone warn) or a note (muted). */
function NoteLine({ children, tone = "muted" }: { children: ReactNode; tone?: "muted" | "warn" }) {
  const Icon = tone === "warn" ? CircleAlert : CircleDashed;
  return (
    <li className="flex items-start gap-1.5 text-muted">
      <Icon className={cn("mt-0.5 size-3.5 shrink-0", tone === "warn" ? "text-warn" : "text-muted")} aria-hidden />
      <span className="min-w-0 wrap-anywhere">{children}</span>
    </li>
  );
}

/** Mounted below the domain hint of the host form; hostId is the saved host (undefined for a new one). */
export function HostDNSRecords({ form, hostId }: { form: HostFormApi; hostId?: string }) {
  const inst = useInstance();
  const can = useCan();
  const fleet = useFleetInstances();
  const allowed = can("certs:read", "*");
  const canWrite = can("certs:write", "*");
  const canDelete = can("certs:delete", "*");
  const canShare = canWrite && can("settings:write", "*");
  const resolve = useFleetResolve();
  const ctrlName = fleet.localName;
  const instName = inst === null ? ctrlName : fleet.nameOf(inst);

  // The zones of the host's instance, asked on that instance (through the fleet proxy for another one), the same way
  // as the plan and the save. The fleet list is only for the controller's zones (shared on save) and the hints about
  // other instances: an instance that is pending or failed there never hides the host's own zones.
  const ownQ = useQuery({
    queryKey: ikey(inst, ["dns", "zones", "instance"]),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/dns/zones")),
    enabled: allowed,
    staleTime: 30_000,
    retry: false,
  });
  const zonesQ = useDNSZones({ selection: "all", enabled: allowed && fleet.isController });
  // whether the other instances' zones are known: else a domain in no zone may still be in one of them
  const others = fleetCheck({
    isController: fleet.isController,
    pending: zonesQ.query.isPending,
    error: zonesQ.query.isError ? (toProblem(zonesQ.query.error).detail ?? "error") : null,
    instances: zonesQ.instances,
    answered: new Set((zonesQ.query.data ?? []).map((p) => p._instance)),
    inst,
  });
  const { ctrl: ctrlZones, other: otherZones } = useMemo(() => fleetZones(zonesQ.query.data ?? [], inst), [zonesQ.query.data, inst]);

  const watched = form.watch("domains") ?? noDomains;
  const network = form.watch("network");
  const names = useDebounced(
    useMemo(() => [...new Set(watched.map((d) => d.trim().toLowerCase().replace(/\.$/, "")).filter(Boolean))].slice(0, 20), [watched]),
    700,
  );
  // the zone the DNS check found for a domain (same query as the domain hint): names the zone a credential misses
  const { check } = useHostDNSCheck(watched, network);
  const checkZone = (d: string) => check.data?.results?.find((r) => r.domain.replace(/\.$/, "") === d)?.zone ?? "";

  const state = boxState({
    allowed,
    names,
    own: { error: ownQ.isError ? (toProblem(ownQ.error).detail ?? "error") : null, data: ownQ.data },
    ctrl: ctrlZones,
    other: otherZones,
    instName,
  });
  const places = state.kind === "ready" || state.kind === "no_credential" ? state.places : [];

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
  // a host only private networks may reach points to the LAN address of the instance (the same rule as the server)
  const nets = useNetworks();
  const local = networkIsLocal(network, nets.data);
  const targets = local
    ? lanAddrs(ownAddrs.data?.lan_addresses)
    : publicAddrs(
        (ownAddrs.data?.addresses ?? []).map((a) => a.addr),
        remote ? [remote.peer] : [],
        remote?.url,
      );
  // The user confirms or edits the address; npme never picks one silently (a controller's own address is known only
  // from what the instances report).
  const [typed, setTyped] = useState<string | null>(null);
  const addr = (typed ?? targets[0] ?? "").trim();
  const addrValid = addr === "" || /^[0-9.]+$|:/.test(addr);
  const addrListId = useId();
  const planAddr = useDebounced(addr, 700);

  const [opts, setOptsState] = useState<Record<string, Opts>>({});
  // the host's "Proxied by Cloudflare": undefined = every record keeps its setting (a new record: off)
  const [proxyChoice, setProxyChoice] = useState<boolean | undefined>(undefined);
  const proxyAll = local ? undefined : proxyChoice;
  const ownNames = places.filter((p) => p.kind === "own").map((p) => p.domain);
  const managed = ownNames.length > 0;
  // domains whose zone only the controller manages, and the controller credentials the save shares for them
  const viaCtrl = places.flatMap((p) => (p.kind === "ctrl" ? [[p.domain, p.zone] as [string, ZoneRef]] : []));
  const elsewhere = places.flatMap((p) => (p.kind === "other" ? [[p.domain, p.zone] as [string, ZoneRef]] : []));
  const unmanaged = places.filter((p) => p.kind === "none").map((p) => p.domain);
  const shares = [...new Map(viaCtrl.map(([, z]) => [z.credentialId, { id: z.credentialId, name: z.credentialName }])).values()];
  const sharing = shares.length > 0 && canShare;
  const ownCreds = ownQ.data?.credentials?.length ?? 0;
  // before a domain is typed the box offers what a domain will get: the instance's own credentials, or the
  // controller's when the user may share them
  const possible = managed || sharing || (names.length === 0 && (ownCreds > 0 || (ctrlZones.length > 0 && canShare)));
  const [manageChoice, setManage] = useState<boolean | null>(null);
  const manage = (manageChoice ?? true) && possible;

  // What the save sends: proxied only where the user switched it (else the record keeps its setting).
  const input: HostDNSInput | undefined =
    canWrite && manage && (managed || sharing)
      ? {
          manage: true,
          ...(addr ? { address: addr } : {}),
          ...(proxyAll !== undefined ? { proxied: proxyAll } : {}),
          domains: Object.entries(opts)
            .filter(([d]) => names.includes(d))
            .map(([domain, o]) => ({ domain, ...(o.proxied !== undefined ? { proxied: o.proxied } : {}), replace: canDelete && (o.replace ?? false) })),
        }
      : undefined;

  // The plan: the same sync as the save, as a dry run on the host's instance.
  const plan = useQuery({
    queryKey: ikey(inst, ["dns", "host-plan", hostId ?? "", names, planAddr, input?.domains, proxyAll, canDelete]),
    queryFn: () =>
      syncHostDNS(
        inst,
        {
          host_id: hostId,
          records: names.map((d) => {
            const proxied = opts[d]?.proxied ?? proxyAll;
            return {
              domain: d,
              ...(planAddr ? { content: planAddr } : {}),
              ...(proxied !== undefined ? { proxied } : {}),
              replace: canDelete && (opts[d]?.replace ?? false),
            };
          }),
          prune: hostId !== undefined && canDelete,
        },
        true,
      ),
    enabled: input !== undefined && managed,
    staleTime: 15_000,
    retry: false,
  });
  const byDomain = new Map<string, DNSHostChange>();
  for (const c of plan.data ?? []) if (c.action !== "delete") byDomain.set(c.domain, c);
  const deletes = (plan.data ?? []).filter((c) => c.action === "delete" || c.action === "keep");
  // the host's switch waits for the plan (the records' proxy settings) instead of showing off and flipping
  const proxyRecords = ownNames.flatMap((d) => {
    const c = byDomain.get(d);
    const counts = c && (c.action === "create" || c.action === "update" || c.action === "unchanged") && c.note !== "proxy_off_private" && c.reason !== "points_already";
    return counts ? [c.record?.proxied === true] : [];
  });
  const proxy = hostProxyState(proxyAll, proxyRecords, ownNames.length === 0 || plan.data !== undefined || plan.isError);

  // The save step reads the latest state through a ref (the form calls it while saving).
  const prepare: Prepare = async (dryRun, onProgress) => {
    if (!input) return undefined;
    if (!sharing) return input;
    // a dry run plans what the instance manages now; the share comes with the real save
    if (dryRun) return managed ? input : undefined;
    try {
      for (const c of shares) {
        const copy = await resolve("dns_credential", fleetValue(c.id), onProgress);
        onProgress(`Using the DNS credential "${c.name}" for DNS management on ${instName}…`);
        unwrap(await clientFor(inst).PUT("/api/v1/dns-credentials/{id}/dns-management", { params: { path: { id: copy } }, body: { enabled: true } }));
      }
      await refreshDNS(inst);
      return input;
    } catch (e) {
      const p = toProblem(e);
      toast({
        title: "DNS credential not shared",
        description: `${[p.detail, p.hint].filter(Boolean).join(" ")} The host is saved without the records of ${viaCtrl.map(([d]) => d).join(", ")}.`,
        tone: "danger",
      });
      return managed ? input : undefined;
    } finally {
      onProgress(null);
    }
  };
  const latest = useRef(prepare);
  useEffect(() => {
    latest.current = prepare;
  });
  useEffect(() => {
    const key = form.control;
    preparers.set(key, (dryRun, onProgress) => latest.current(dryRun, onProgress));
    return () => {
      preparers.delete(key);
    };
  }, [form.control]);

  const manageId = useId();
  const proxyId = useId();
  if (state.kind === "hidden") return null;
  if (state.kind === "loading")
    return (
      <p className={cn(boxClass, "flex items-center gap-2 text-muted")} aria-live="polite">
        <LoaderCircle className="size-4 shrink-0 animate-spin" aria-hidden />
        DNS records: reading the Cloudflare zones of {instName}…
      </p>
    );
  if (state.kind === "error")
    return (
      <div className={cn(boxClass, "flex flex-wrap items-center gap-2")} aria-live="polite">
        <CircleAlert className="size-4 shrink-0 text-warn" aria-hidden />
        <span className="min-w-0 text-muted">
          DNS records: the Cloudflare zones of {instName} could not be read: {state.detail}
        </span>
        <Button size="sm" variant="ghost" pending={ownQ.isFetching} onClick={() => void ownQ.refetch()}>
          <RotateCw aria-hidden />
          Try again
        </Button>
      </div>
    );

  // lines for domains this box cannot manage: another instance's zone, or no zone at all (and why)
  const elsewhereLines = elsewhere.map(([d, z]) => (
    <NoteLine key={`other-${d}`} tone="warn">
      {d} is in the zone {z.name}, which {z.instanceName} manages. npme keeps a host&apos;s records with the DNS credentials of the host&apos;s own
      instance: switch on DNS management for a Cloudflare credential on {instName} (on the{" "}
      <Link to="/dns" className="text-accent hover:underline">
        DNS
      </Link>{" "}
      page).
    </NoteLine>
  ));
  const unmanagedLines = noZoneReasons(unmanaged, ownQ.data ?? {}, instName, checkZone, others).map((t) => (
    <NoteLine key={t} tone="warn">
      {t}
    </NoteLine>
  ));
  // the other instances' zones are not known: the lines above say so, this asks again
  const recheck = unmanaged.length > 0 && others.state !== "ok" && (
    <li className="flex items-center gap-2 text-muted">
      {others.state === "pending" ? (
        <>
          <LoaderCircle className="size-3.5 shrink-0 animate-spin" aria-hidden />
          Looking for the zones on the other instances…
        </>
      ) : (
        <Button size="sm" variant="ghost" pending={zonesQ.query.isFetching} onClick={() => void zonesQ.query.refetch()}>
          <RotateCw aria-hidden />
          Try again
        </Button>
      )}
    </li>
  );

  if (state.kind === "no_credential")
    return (
      <div className={boxClass} aria-live="polite">
        <p className="flex items-start gap-2 text-muted">
          <Cloud className="mt-0.5 size-4 shrink-0" aria-hidden />
          <span>
            Link a Cloudflare credential on the{" "}
            <Link to="/dns" className="text-accent hover:underline">
              DNS page
            </Link>{" "}
            to manage records and the Cloudflare proxy.
          </span>
        </p>
        {elsewhereLines.length > 0 && <ul className="space-y-1">{elsewhereLines}</ul>}
      </div>
    );

  return (
    <div className={boxClass} aria-live="polite">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Cloud className="size-4 shrink-0 text-accent" aria-hidden />
        <Checkbox id={manageId} checked={manage} disabled={!canWrite || !possible} onCheckedChange={(v) => setManage(v === true)} />
        <label htmlFor={manageId} className="font-medium">
          Manage DNS records for this host
        </label>
        {manage && canWrite && (
          <span className="inline-flex items-center gap-1.5">
            <label htmlFor={`${addrListId}-a`} className="text-muted">
              Points to
            </label>
            <Input
              id={`${addrListId}-a`}
              mono
              value={typed ?? targets[0] ?? ""}
              onChange={(e) => setTyped(e.target.value)}
              list={addrListId}
              placeholder="192.0.2.10"
              aria-invalid={!addrValid || undefined}
              className="h-8 w-48"
            />
            <datalist id={addrListId}>
              {targets.map((t) => (
                <option key={t} value={t} />
              ))}
            </datalist>
          </span>
        )}
        {manage && canWrite && !local && (
          <span className="inline-flex items-center gap-1.5">
            {proxy.pending && <LoaderCircle className="size-3.5 shrink-0 animate-spin text-muted" aria-label="Reading the records" />}
            <Switch
              id={proxyId}
              checked={proxy.checked}
              disabled={proxy.pending}
              onCheckedChange={(v) => {
                setProxyChoice(v);
                // the host's switch sets every domain; a domain's own switch overrides it again afterwards
                setOptsState((s) => Object.fromEntries(Object.entries(s).map(([d, o]) => [d, { ...o, proxied: undefined }])));
              }}
            />
            <label htmlFor={proxyId}>Proxied by Cloudflare</label>
            {proxy.mixed && <span className="text-muted">(some records proxied)</span>}
          </span>
        )}
        <Link to="/dns" className="text-accent hover:underline">
          DNS records
        </Link>
      </div>
      {!canWrite && <p className="text-muted">Changing DNS records needs the certs:write permission.</p>}
      {names.length === 0 && <p className="text-muted">Enter a domain to see the records npme will create.</p>}
      {manage && canWrite && names.length > 0 && !addr && !ownAddrs.isPending && (
        <p className="text-warn">
          {local
            ? "This host is only for your network and npme knows no LAN address of this instance: enter the address the domains should point to, or set it on the DNS page (LAN addresses)."
            : "npme knows no public address of this instance: enter the address the domains should point to."}
        </p>
      )}
      {manage && canWrite && addr !== "" && targets.length > 0 && !targets.includes(addr) && (
        <p className="text-muted">
          {local
            ? `This address is not a LAN address npme knows for ${instName}; check it before you save.`
            : `This address is not one the fleet reports for ${instName}; check it before you save.`}
        </p>
      )}
      {manage && canWrite && local && (
        <p className="text-muted">The host is only for your network: its records point to the LAN address and are never proxied by Cloudflare.</p>
      )}
      {manage && canWrite && names.length > 0 && (
        <ul className="space-y-1">
          {ownNames.map((d) => {
            const c = byDomain.get(d);
            return (
              <li key={d} className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="font-mono wrap-anywhere">{d}</span>
                {c ? (
                  <ChangeLine
                    c={c}
                    addr={addr}
                    opts={opts[d] ?? {}}
                    setOpts={(o) => setOptsState((s) => ({ ...s, [d]: o }))}
                    disabled={!canWrite}
                    mayDelete={canDelete}
                    hostChoice={proxyAll}
                  />
                ) : plan.isError ? (
                  <span className="text-danger">{toProblem(plan.error).detail}</span>
                ) : (
                  <LoaderCircle className="size-3.5 animate-spin text-muted" aria-label="Planning" />
                )}
              </li>
            );
          })}
          {sharing &&
            viaCtrl.map(([d, z]) => (
              <li key={`ctrl-${d}`} className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="font-mono wrap-anywhere">{d}</span>
                <span className="inline-flex items-center gap-1.5 text-muted">
                  <CircleCheck className="size-3.5 shrink-0 text-ok" aria-hidden />
                  DNS: Create {addr.includes(":") ? "AAAA" : "A"} record{addr ? ` → ${addr}` : ""}
                  {proxyAll ? " (proxied by Cloudflare)" : ""} — Save first shares &quot;{z.credentialName}&quot; from {ctrlName} with {instName} and uses it
                  there for DNS management
                </span>
              </li>
            ))}
          {deletes.map((c) => (
            <li key={`del-${c.domain}-${c.type}`} className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="font-mono wrap-anywhere">{c.domain}</span>
              <ChangeLine c={c} addr={addr} opts={{}} setOpts={() => {}} disabled mayDelete={canDelete} />
            </li>
          ))}
        </ul>
      )}
      {(elsewhereLines.length > 0 || unmanagedLines.length > 0 || (!sharing && viaCtrl.length > 0)) && (
        <ul className="space-y-1">
          {!sharing &&
            viaCtrl.map(([d, z]) => (
              <NoteLine key={`ctrl-${d}`} tone="warn">
                {d}: {ctrlName} manages the zone {z.name} with &quot;{z.credentialName}&quot;. Sharing it with {instName} needs settings:write and
                certs:write on {ctrlName}; the host is saved without this record.
              </NoteLine>
            ))}
          {elsewhereLines}
          {unmanagedLines}
          {recheck}
        </ul>
      )}
      {manage && canWrite && names.length > 0 && (managed || sharing) && <p className="text-xs text-muted">Applied when you save the host.</p>}
    </div>
  );
}
