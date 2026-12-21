import { describe, expect, it } from "vitest";
import { isPublicAddr, publicAddrs, recordAdvice, verdictHint, type DNSCheckResult } from "./dnsHint";

const res = (r: Partial<DNSCheckResult>): DNSCheckResult => ({
  domain: "shop.example.com",
  checked: "shop.example.com",
  verdict: "none",
  records: [],
  other: [],
  zone: "example.com",
  nameservers: "",
  source: "dns",
  cloudflare_proxied: false,
  ...r,
});

describe("isPublicAddr", () => {
  it("keeps public and drops private, loopback, CGNAT, ULA and link-local addresses", () => {
    for (const a of ["192.0.2.1", "198.51.100.7", "2001:db8::1", "::ffff:192.0.2.1"]) expect(isPublicAddr(a)).toBe(true);
    for (const a of ["10.0.0.1", "172.16.5.1", "192.168.1.2", "127.0.0.1", "100.64.0.1", "169.254.1.1", "fd00::1", "fe80::1", "::1", "nope"])
      expect(isPublicAddr(a)).toBe(false);
  });
  it("publicAddrs dedupes and puts IPv4 first", () => {
    expect(publicAddrs(["2001:db8::1", "192.0.2.1"], ["::ffff:192.0.2.1", "10.0.0.1"])).toEqual(["192.0.2.1", "2001:db8::1"]);
  });
});

describe("verdictHint", () => {
  const target = ["192.0.2.1", "2001:db8::1"];
  it("advises an A record first", () => {
    expect(recordAdvice(target)).toBe("an A record to 192.0.2.1");
    expect(recordAdvice(["2001:db8::1"])).toBe("an AAAA record to 2001:db8::1");
    expect(recordAdvice([])).toBeNull();
  });
  it("says what to do per verdict", () => {
    expect(verdictHint(res({ verdict: "points_here", records: ["192.0.2.1"] }), target)).toEqual({ tone: "ok", text: "Points here" });
    expect(verdictHint(res({ verdict: "points_here", records: ["192.0.2.1", "2001:db8::9"], other: ["2001:db8::9"] }), target).tone).toBe("warn");
    expect(verdictHint(res({ verdict: "elsewhere", records: ["198.51.100.7"] }), target).text).toBe(
      "Points to 198.51.100.7 — set an A record to 192.0.2.1",
    );
    expect(verdictHint(res({ verdict: "proxied", records: ["104.16.1.1"] }), target).text).toBe(
      "Behind a proxy like Cloudflare (proxied): fine if the proxy's origin is 192.0.2.1",
    );
    expect(verdictHint(res({ verdict: "none" }), target).text).toBe("No record yet — set an A record to 192.0.2.1");
    expect(verdictHint(res({ verdict: "none" }), []).text).toBe("No record yet");
  });
  it("names Cloudflare when the zone's records were read through its API", () => {
    expect(verdictHint(res({ verdict: "points_here", source: "cloudflare_api", cloudflare_proxied: true }), target).text).toBe(
      "Points here (proxied by Cloudflare)",
    );
    expect(verdictHint(res({ verdict: "elsewhere", records: ["198.51.100.7"], source: "cloudflare_api", cloudflare_proxied: true }), target).text).toBe(
      "Cloudflare forwards it to 198.51.100.7 (proxied) — change the record's content to 192.0.2.1",
    );
  });
});

describe("verdictHint without the right to see everything", () => {
  it("names a private answer without an address and a domain that was not checked", () => {
    expect(verdictHint(res({ verdict: "private" }), ["192.0.2.10"])).toMatchObject({ tone: "warn", text: expect.stringContaining("private address") });
    expect(verdictHint(res({ verdict: "not_allowed" }), ["192.0.2.10"]).text).toMatch(/^Not checked/);
  });
});
