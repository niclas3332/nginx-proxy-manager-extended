// "Point your domain to" and the DNS check of each domain in the host form. Everything runs on the instance the host
// is saved on (through the fleet proxy for another instance): its public addresses, its resolver, its linked
// Cloudflare credentials. It only informs and never blocks saving.
import { useMutation, useQuery } from "@tanstack/react-query";
import { CircleAlert, CircleCheck, CircleDashed, CircleX, Cloud, LoaderCircle, Plus } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import { clientFor, unwrap } from "../../api/client";
import { CopyButton } from "../../components/CopyButton";
import { Button } from "../../components/ui/button";
import { Select } from "../../components/ui/select";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { refreshDNS } from "../dns/api";
import { DNSCredentialDialog } from "../dns-credentials/DNSCredentialDialog";
import { useDNSCredentials, useDNSProviders, type DNSCredential } from "../dns-credentials/api";
import { credentialOptions, fleetCredentialOptions } from "../dns-credentials/options";
import { SharedOnSaveNote, SharingProgress } from "../fleet/FleetPickNotes";
import { fleetIdOf } from "../fleet/fleetPick";
import { ikey, invalidateFor, useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import { useFleetOffers, useFleetResolve } from "../fleet/useFleetPick";
import { useNetworks } from "../networks/api";
import { lanAddrs, networkIsLocal, publicAddrs, verdictHint, type DNSCheckResult, type Hint, type HostNetwork, type LANInfo } from "./dnsHint";

const keyPublic = ["system", "public-addresses"] as const;
const keySettings = ["settings", "dns-check"] as const;
const keyCheck = ["hosts", "dns-check"] as const;

/** value after it stayed the same for ms (the check runs while the user types, not on every key). */
function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

const toneIcon: Record<Hint["tone"], typeof CircleCheck> = { ok: CircleCheck, warn: CircleAlert, danger: CircleX, muted: CircleDashed };
const toneText: Record<Hint["tone"], string> = { ok: "text-ok", warn: "text-warn", danger: "text-danger", muted: "text-muted" };

/** Link a Cloudflare credential of the instance (or of the controller, shared on link) for exact checks of proxied records. */
function LinkCloudflare({ linkedIds }: { linkedIds: string[] }) {
  const inst = useInstance();
  const can = useCan();
  const creds = useDNSCredentials();
  const providers = useDNSProviders();
  const cfCreds = useMemo(() => (creds.data ?? []).filter((c) => c.provider === "cloudflare"), [creds.data]);
  const fleetCreds = useFleetOffers<DNSCredential>("dns_credential", creds.data);
  const resolve = useFleetResolve();
  const [choice, setChoice] = useState("");
  const [adding, setAdding] = useState(false);
  const [sharing, setSharing] = useState<string | null>(null);
  const link = useMutation({
    mutationFn: async (id: string) => {
      const real = await resolve("dns_credential", id, setSharing);
      setSharing(null);
      return unwrap(
        await clientFor(inst).PUT("/api/v1/settings/dns-check", { body: { cloudflare_credential_ids: [...linkedIds.filter((x) => x !== real), real] } }),
      );
    },
    onError: (e) => {
      setSharing(null);
      const p = toProblem(e);
      toast({ title: "Cloudflare credential not linked", description: [p.detail, p.hint].filter(Boolean).join(" "), tone: "danger" });
    },
    onSettled: () => Promise.all([invalidateFor(inst, keySettings), invalidateFor(inst, keyCheck), refreshDNS(inst)]),
  });
  if (!can("settings:write"))
    return <p className="text-muted">Linking a Cloudflare credential needs the settings:write permission.</p>;
  const options = [
    ...credentialOptions(cfCreds, providers.data ?? [], []),
    ...fleetCredentialOptions(
      fleetCreds.offers.filter((o) => o.item.provider === "cloudflare"),
      providers.data ?? [],
      fleetCreds.group,
    ),
  ];
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        {options.length > 0 && (
          <Select
            value={choice}
            onValueChange={setChoice}
            options={options}
            placeholder="Choose a Cloudflare credential"
            aria-label="Cloudflare credential"
            className="w-auto min-w-56"
          />
        )}
        {options.length > 0 && (
          <Button size="sm" disabled={!choice} pending={link.isPending} onClick={() => link.mutate(choice)}>
            Link
          </Button>
        )}
        {can("certs:write") && (
          <Button size="sm" variant="secondary" onClick={() => setAdding(true)}>
            <Plus aria-hidden />
            Add Cloudflare credential
          </Button>
        )}
      </div>
      {fleetIdOf(choice) !== null && (
        <SharedOnSaveNote what="DNS credential" controllerName={fleetCreds.controllerName} instanceName={fleetCreds.instanceName} />
      )}
      <SharingProgress text={sharing} />
      <DNSCredentialDialog open={adding} onOpenChange={setAdding} provider="cloudflare" onSaved={(c) => link.mutate(c.id)} />
    </div>
  );
}

/** The linked Cloudflare credentials with Unlink. */
function LinkedCloudflare({ links }: { links: { id: string; name: string; missing: boolean }[] }) {
  const inst = useInstance();
  const can = useCan();
  const unlink = useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await clientFor(inst).PUT("/api/v1/settings/dns-check", {
          body: { cloudflare_credential_ids: links.map((l) => l.id).filter((x) => x !== id) },
        }),
      ),
    onError: (e) => toast({ title: "Not unlinked", description: toProblem(e).detail, tone: "danger" }),
    onSettled: () => Promise.all([invalidateFor(inst, keySettings), invalidateFor(inst, keyCheck), refreshDNS(inst)]),
  });
  return (
    <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-muted">
      <Cloud className="size-4 shrink-0" aria-hidden />
      <span>
        Cloudflare zones are checked and managed (<Link to="/dns" className="text-accent hover:underline">DNS</Link>) with{" "}
        {links.map((l, i) => (
          <span key={l.id}>
            {i > 0 && ", "}
            <span className="font-medium text-ink">{l.missing ? "a deleted credential" : l.name}</span>
          </span>
        ))}
        .
      </span>
      {can("settings:write") &&
        links.map((l) => (
          <Button key={l.id} size="sm" variant="ghost" pending={unlink.isPending && unlink.variables === l.id} onClick={() => unlink.mutate(l.id)}>
            Unlink {links.length > 1 ? (l.missing ? "deleted" : l.name) : ""}
          </Button>
        ))}
    </p>
  );
}

/** The address chips of "Point your domain to". */
function AddrChips({ addrs }: { addrs: string[] }) {
  return (
    <>
      {addrs.map((a) => (
        <span key={a} className="inline-flex items-center gap-1 rounded bg-surface px-1.5 py-0.5 font-mono text-[12.5px]">
          <span className="text-muted">{a.includes(":") ? "AAAA" : "A"}</span> {a}
          <CopyButton value={a} label={`Copy ${a}`} />
        </span>
      ))}
    </>
  );
}

/** "Point your domain to" for a host only private networks may reach: the LAN address of the instance. */
export function LANTarget({ lan }: { lan: LANInfo }) {
  if (lan.addrs.length > 0)
    return (
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="text-muted">Point your domain to</span>
        <AddrChips addrs={lan.addrs} />
        <span className="text-muted">(this server in your network: the host is only for your network)</span>
      </div>
    );
  if (lan.known) return <p className="text-muted">This host is only for your network: point your domain to this server&apos;s LAN address.</p>;
  return (
    <p className="text-muted">
      This host is only for your network: point your domain to this server&apos;s LAN address. npme does not know it — set it on the{" "}
      <Link to="/dns" className="text-accent hover:underline">
        DNS
      </Link>{" "}
      page (LAN addresses).
    </p>
  );
}

/**
 * The DNS check of the host form's domains on the current instance (check-host-dns): one query for the domain hint and
 * the DNS records box (same key, so one request). names = the debounced, normalized domains.
 */
export function useHostDNSCheck(domains: string[], network?: HostNetwork) {
  const inst = useInstance();
  const fleet = useFleetInstances();
  // the controller's view of another instance (the address its connection reached, its URL's addresses)
  const remote = inst === null ? undefined : fleet.find(inst)?.addresses;
  const fleetView = useMemo(() => (remote ? publicAddrs([remote.peer], remote.url) : []), [remote]);
  const names = useDebounced(
    useMemo(() => [...new Set(domains.map((d) => d.trim().toLowerCase()).filter(Boolean))].slice(0, 20), [domains]),
    700,
  );
  const mode = network?.mode;
  const custom = mode === "custom";
  const networkQuery =
    mode === "everyone" || mode === "local" || mode === "vpn" || mode === "custom"
      ? {
          network: mode,
          ...(custom && network?.network_ids?.length ? { network_ids: network.network_ids } : {}),
          ...(custom && network?.cidrs?.length ? { cidrs: network.cidrs } : {}),
        }
      : {};
  const check = useQuery({
    queryKey: ikey(inst, [...keyCheck, names, fleetView, networkQuery]),
    enabled: names.length > 0,
    queryFn: async () =>
      unwrap(
        await clientFor(inst).GET("/api/v1/hosts/dns-check", {
          params: { query: { domains: names, ...(fleetView.length ? { addresses: fleetView } : {}), ...networkQuery } },
          // the API reads comma-separated lists
          querySerializer: { array: { style: "form", explode: false } },
        }),
      ),
    staleTime: 30_000,
    retry: false,
  });
  return { names, check, fleetView };
}

/**
 * Where the host's domains must point and what DNS answers for each of them now. Mounted below the domains of the
 * host form; domains is the form's list, network its network (a host only private networks may reach points to the
 * instance's LAN address).
 */
export function DomainTargetHint({ domains, network }: { domains: string[]; network?: HostNetwork }) {
  const inst = useInstance();
  const client = clientFor(inst);

  const own = useQuery({
    queryKey: ikey(inst, keyPublic),
    queryFn: async () => unwrap(await client.GET("/api/v1/system/public-addresses")),
    staleTime: 60_000,
    retry: false,
  });
  const settings = useQuery({
    queryKey: ikey(inst, keySettings),
    queryFn: async () => unwrap(await client.GET("/api/v1/settings/dns-check")),
    retry: false,
  });

  const { names, check, fleetView } = useHostDNSCheck(domains, network);
  const nets = useNetworks();

  const target = publicAddrs(
    (own.data?.addresses ?? []).map((a) => a.addr),
    fleetView,
    check.data?.public_addresses,
  );
  const byDomain = new Map<string, DNSCheckResult>((check.data?.results ?? []).map((r) => [r.domain, r]));
  const cfZones = [...new Set((check.data?.results ?? []).filter((r) => r.nameservers === "cloudflare").map((r) => r.zone))];
  const links = settings.data?.cloudflare_credentials ?? [];
  // the instance's DNS checks used their Cloudflare budget: the verdicts come from DNS for a few minutes
  const cfPaused = check.data?.notes?.includes("cloudflare_budget") ?? false;
  // only private networks may reach the host: its domains point to the instance's LAN address
  const results = check.data?.results ?? [];
  const local = results.length > 0 ? results.some((r) => r.expect === "lan") : networkIsLocal(network, nets.data);
  const lan: LANInfo = { addrs: lanAddrs(own.data?.lan_addresses), known: (own.data?.lan_known ?? false) || (check.data?.lan_known ?? false) };

  if (own.isPending && names.length === 0) return null;
  return (
    <div className="space-y-2 rounded-lg border border-line bg-raised/40 px-3.5 py-2.5 text-[13px]" aria-live="polite">
      {local ? (
        !own.isPending && <LANTarget lan={lan} />
      ) : target.length > 0 ? (
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="text-muted">Point your domain to</span>
          <AddrChips addrs={target} />
        </div>
      ) : (
        !own.isPending && (
          <p className="text-muted">
            This instance is only reachable in your network (no public address known)
            {own.data?.role === "off" ? ": npme learns its public address from the fleet." : "."}
          </p>
        )
      )}
      {names.length > 0 && (
        <ul className="space-y-1">
          {names.map((d) => {
            const r = byDomain.get(d);
            if (!r)
              return (
                <li key={d} className="flex items-center gap-2 text-muted">
                  {check.isFetching ? <LoaderCircle className="size-4 shrink-0 animate-spin" aria-hidden /> : <CircleDashed className="size-4 shrink-0" aria-hidden />}
                  <span className="font-mono">{d}</span>
                  <span>
                    {check.isError
                      ? `DNS check not possible: ${toProblem(check.error).detail ?? "error"}`
                      : check.isFetching
                        ? "checking DNS…"
                        : ""}
                  </span>
                </li>
              );
            // without a public address the check cannot say "set an A record to …"
            const h = verdictHint(r, target, lan);
            const Icon = toneIcon[h.tone];
            return (
              <li key={d} className="flex items-start gap-2">
                <Icon className={cn("mt-0.5 size-4 shrink-0", toneText[h.tone])} aria-hidden />
                <span className="font-mono wrap-anywhere">{d}</span>
                <span className={cn("min-w-0", h.tone === "danger" ? "text-danger" : "text-muted")}>
                  {h.text}
                  {r.cloudflare_error && !cfPaused ? ` (Cloudflare: ${r.cloudflare_error})` : ""}
                </span>
              </li>
            );
          })}
        </ul>
      )}
      {cfPaused && <p className="text-muted">Cloudflare check paused for a few minutes — these verdicts come from DNS only.</p>}
      {links.length > 0 && <LinkedCloudflare links={links} />}
      {cfZones.length > 0 && links.length === 0 && settings.isSuccess && (
        <div className="space-y-2 border-t border-line pt-2">
          <p className="flex items-start gap-2">
            <Cloud className="mt-0.5 size-4 shrink-0 text-accent" aria-hidden />
            <span>
              Your DNS is at Cloudflare ({cfZones.join(", ")}) — link a Cloudflare credential to check proxied records exactly. npme then reads the
              zone's records through the Cloudflare API and can set the host's records for you (DNS management).
            </span>
          </p>
          <LinkCloudflare linkedIds={[]} />
        </div>
      )}
    </div>
  );
}
