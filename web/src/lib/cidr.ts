const fmt = new Intl.NumberFormat("en-GB");

function ipv4(s: string): number | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = n * 256 + Number(p);
  }
  return n;
}

function ipv4Text(n: number): string {
  return [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
}

/**
 * Plain-language reading of an address range for the help next to CIDR inputs:
 * "192.0.2.0/24" → "192.0.2.0 – 192.0.2.255 (256 addresses)", "192.0.2.7/32" → "only 192.0.2.7".
 * IPv6 gets a short note; anything else null (the server has the final word on validity).
 */
export function describeCIDR(cidr: string): string | null {
  const m = /^([^/]+)\/(\d{1,3})$/.exec(cidr.trim());
  if (!m) return null;
  const bits = Number(m[2]);
  if (m[1].includes(":")) return bits <= 128 ? (bits === 128 ? "one IPv6 address" : `IPv6 range (/${bits})`) : null;
  const ip = ipv4(m[1]);
  if (ip === null || bits > 32) return null;
  const size = 2 ** (32 - bits);
  const first = Math.floor(ip / size) * size;
  if (size === 1) return `only ${ipv4Text(first)}`;
  if (bits === 0) return "every IPv4 address";
  return `${ipv4Text(first)} – ${ipv4Text(first + size - 1)} (${fmt.format(size)} addresses)`;
}
