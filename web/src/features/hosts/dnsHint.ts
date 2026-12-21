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

/** What the check of one domain means for the user, with what to do. target = the public addresses of the instance. */
export function verdictHint(r: DNSCheckResult, target: string[]): Hint {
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
