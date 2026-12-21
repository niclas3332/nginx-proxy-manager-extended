// Texts of the DNS check in the host form: where a domain must point and what DNS answers for it now.
import type { components } from "../../api/schema";

export type DNSCheckResult = components["schemas"]["DnsCheckResultBody"];

/** One IPv4 address as a number, null when s is none. */
function v4(s: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  return p.every((n) => n <= 255) ? p : null;
}

/**
 * Whether s is a public address: not private (10/8, 172.16/12, 192.168/16, fc00::/7), loopback, link-local, CGNAT
 * (100.64/10), multicast, unspecified or broadcast. The same rule as the server (dnscheck.Public).
 */
export function isPublicAddr(s: string): boolean {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(s.trim());
  const a = v4(mapped ? mapped[1] : s.trim());
  if (a) {
    const [x, y] = a;
    if (x === 0 || x === 10 || x === 127 || x >= 224) return false;
    if (x === 100 && y >= 64 && y <= 127) return false;
    if (x === 169 && y === 254) return false;
    if (x === 172 && y >= 16 && y <= 31) return false;
    if (x === 192 && y === 168) return false;
    return true;
  }
  const t = s.trim().toLowerCase();
  if (!t.includes(":") || !/^[0-9a-f:.]+$/.test(t)) return false;
  if (t === "::" || t === "::1") return false;
  const first = parseInt(t.split(":")[0] || "0", 16);
  if ((first & 0xfe00) === 0xfc00) return false; // ULA fc00::/7
  if ((first & 0xffc0) === 0xfe80) return false; // link-local fe80::/10
  if ((first & 0xff00) === 0xff00) return false; // multicast
  return (first & 0xe000) === 0x2000; // global unicast 2000::/3
}

/** The public addresses of lists, distinct, IPv4 first. */
export function publicAddrs(...lists: (string[] | undefined | null)[]): string[] {
  const out = new Set<string>();
  for (const l of lists) for (const s of l ?? []) if (s && isPublicAddr(s)) out.add(s.trim().replace(/^::ffff:/i, ""));
  return [...out].sort((a, b) => Number(a.includes(":")) - Number(b.includes(":")) || a.localeCompare(b));
}

/** "an A record to 192.0.2.1" (IPv4 first) or "an AAAA record to …"; null without an address. */
export function recordAdvice(target: string[]): string | null {
  const a = target.find((t) => !t.includes(":"));
  if (a) return `an A record to ${a}`;
  const aaaa = target.find((t) => t.includes(":"));
  return aaaa ? `an AAAA record to ${aaaa}` : null;
}

export type Hint = { tone: "ok" | "warn" | "danger" | "muted"; text: string };

const list = (l: string[]) => (l.length > 3 ? `${l.slice(0, 3).join(", ")} +${l.length - 3}` : l.join(", "));

/** A host's network, as the form holds it. */
export type HostNetwork = { mode: string; network_ids?: string[]; cidrs?: string[] };

/**
 * Whether every address of a CIDR (or a single address) is private, ULA, CGNAT, loopback or link-local — the same
 * rule as the server (dnscheck.LocalOnly). Anything it cannot read counts as public.
 */
export function cidrIsLocal(raw: string): boolean {
  const [addr, bitsText] = raw.trim().split("/");
  const a = v4(addr);
  if (a) {
    const bits = bitsText === undefined ? 32 : Number(bitsText);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const [x, y] = a;
    if (x === 10 || x === 127) return bits >= 8;
    if (x === 172 && y >= 16 && y <= 31) return bits >= 12;
    if (x === 192 && y === 168) return bits >= 16;
    if (x === 100 && y >= 64 && y <= 127) return bits >= 10;
    if (x === 169 && y === 254) return bits >= 16;
    return false;
  }
  const t = addr.toLowerCase();
  if (!t.includes(":") || !/^[0-9a-f:]+$/.test(t)) return false;
  const bits = bitsText === undefined ? 128 : Number(bitsText);
  if (!Number.isInteger(bits) || bits < 0 || bits > 128) return false;
  if (t === "::1") return bits === 128;
  const first = t.startsWith("::") ? 0 : parseInt(t.split(":")[0], 16);
  if ((first & 0xfe00) === 0xfc00) return bits >= 7; // ULA fc00::/7
  if ((first & 0xffc0) === 0xfe80) return bits >= 10; // link-local fe80::/10
  return false;
}

/**
 * Whether only private networks may reach a host with this network: modes local and vpn, or custom with CIDRs and
 * networks that are all private (networks = the instance's networks with their CIDRs; an unknown one counts as
 * public). The server decides the same way (the DNS check answers expect "lan").
 */
export function networkIsLocal(network: HostNetwork | undefined, networks: { id: string; cidrs?: string[] | null }[] = []): boolean {
  if (!network) return false;
  if (network.mode === "local" || network.mode === "vpn") return true;
  if (network.mode !== "custom") return false;
  const cidrs = [...(network.cidrs ?? [])];
  for (const id of network.network_ids ?? []) {
    const n = networks.find((x) => x.id === id);
    if (!n) return false;
    cidrs.push(...(n.cidrs ?? []));
  }
  return cidrs.length > 0 && cidrs.every(cidrIsLocal);
}

/** The LAN addresses of the instance, IPv4 first (get-public-addresses lan_addresses). */
export function lanAddrs(items: { addr: string }[] | undefined | null): string[] {
  const out = [...new Set((items ?? []).map((a) => a.addr.trim()).filter(Boolean))];
  return out.sort((a, b) => Number(a.includes(":")) - Number(b.includes(":")));
}

/** What npme knows of the LAN address of the instance: the addresses (empty when not shown to the user) and whether one is known. */
export type LANInfo = { addrs: string[]; known: boolean };

const LAN_HOW = "set it on the DNS page (LAN addresses)";

/** What the check of one domain of a host only for private networks (expect "lan") means. */
function lanHint(r: DNSCheckResult, lan: LANInfo): Hint {
  const records = r.records ?? [];
  const other = r.other ?? [];
  const addr = lan.addrs.find((t) => !t.includes(":")) ?? lan.addrs[0];
  const pointTo = addr ? `point it to the LAN address ${addr}` : "point it to this server's LAN address";
  switch (r.verdict) {
    case "points_here":
      if (other.length > 0)
        return { tone: "warn", text: `Points to this npme in your network, but also to ${list(other)} — remove that record` };
      return { tone: "ok", text: "Points to this npme in your network" };
    case "lan_other":
      return {
        tone: "warn",
        text: `Points to ${records.length ? list(records) : "a private address"} in your network; npme cannot confirm it is this server`,
      };
    case "not_local": {
      const what =
        r.source === "cloudflare_api" && r.cloudflare_proxied
          ? "Cloudflare proxies it, and Cloudflare cannot reach a LAN address — turn the proxy off and"
          : `Points to ${records.length ? list(records) : "a public address"} — this host is only for your network,`;
      if (!lan.known) return { tone: "warn", text: `${what} point it to this server's LAN address (npme does not know it: ${LAN_HOW})` };
      return { tone: "danger", text: `${what} ${pointTo}` };
    }
    case "resolves":
      return {
        tone: "muted",
        text: `Points to ${records.length ? list(records) : "a private address"}; npme does not know the LAN address of this server to compare — ${LAN_HOW}`,
      };
    case "none":
      return { tone: "warn", text: lan.known ? `No record yet — ${pointTo}` : "No record yet" };
    default:
      return verdictHint({ ...r, expect: "public" }, []);
  }
}


/**
 * What the check of one domain means for the user, with what to do. target = the public addresses of the instance;
 * lan = its LAN addresses, for a domain of a host only private networks may reach (expect "lan").
 */
export function verdictHint(r: DNSCheckResult, target: string[], lan: LANInfo = { addrs: [], known: false }): Hint {
  if (r.expect === "lan") return lanHint(r, lan);
  const set = recordAdvice(target);
  const viaCF = r.source === "cloudflare_api";
  const records = r.records ?? [];
  const other = r.other ?? [];
  switch (r.verdict) {
    case "points_here": {
      const proxied = viaCF && r.cloudflare_proxied ? " (proxied by Cloudflare)" : "";
      if (other.length > 0)
        return { tone: "warn", text: `Points here${proxied}, but also to ${list(other)} — remove that record or point it here too` };
      return { tone: "ok", text: `Points here${proxied}` };
    }
    case "proxied":
      return {
        tone: "muted",
        text: target.length
          ? `Behind a proxy like Cloudflare (proxied): fine if the proxy's origin is ${target[0]}`
          : "Behind a proxy like Cloudflare (proxied)",
      };
    case "elsewhere":
      if (viaCF && r.cloudflare_proxied)
        return {
          tone: "danger",
          text: `Cloudflare forwards it to ${list(records)} (proxied)${target.length ? ` — change the record's content to ${target.find((t) => !t.includes(":")) ?? target[0]}` : ""}`,
        };
      return { tone: "danger", text: `Points to ${list(records)}${set ? ` — set ${set}` : ""}` };
    case "resolves":
      return { tone: "muted", text: `Points to ${list(records)}` };
    case "none":
      return { tone: "warn", text: set ? `No record yet — set ${set}` : "No record yet" };
    case "error":
      return { tone: "warn", text: `DNS check failed: ${r.error || "no answer"}` };
    case "private":
      return { tone: "warn", text: "Points to a private address (LAN, loopback or CGNAT) — only reachable in that network" };
    case "not_allowed":
      return { tone: "muted", text: "Not checked: you may check only the domains of hosts you can read" };
    default:
      return { tone: "muted", text: "Not a domain name" };
  }
}
