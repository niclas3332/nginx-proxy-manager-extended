// Keyed address hashes (owner UX round 2026-12-21, items 27 and 29): a fleet view sends one random salt to every
// instance, each answers its addresses as HMAC-SHA256 under that salt (first 8 bytes, hex), so the view counts an
// address seen on several instances once. Used by the honeypot statistics and the Threats page.

/**
 * A random 16-byte salt (hex) for one query: every instance gets the same one, so their address hashes match each
 * other, and nobody without it can reverse a hash (an unsalted hash of an IPv4 address can be brute-forced).
 */
export function newSalt(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

const hexBytes = (hex: string) => new Uint8Array((hex.match(/../g) ?? []).map((x) => parseInt(x, 16)));

/**
 * The hash an instance gives each of ips under salt (hex): the same HMAC-SHA256 over the address text, first 8 bytes,
 * hex. Lets the page find the address behind a hash it already knows from an address list.
 */
export async function hashAddresses(salt: string, ips: string[]): Promise<Map<string, string>> {
  const key = await crypto.subtle.importKey("raw", hexBytes(salt), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const enc = new TextEncoder();
  const out = new Map<string, string>();
  for (const ip of new Set(ips)) {
    const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(ip)));
    out.set(
      ip,
      Array.from(sig.slice(0, 8), (x) => x.toString(16).padStart(2, "0")).join(""),
    );
  }
  return out;
}
