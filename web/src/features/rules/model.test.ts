import { describe, expect, it } from "vitest";
import { isHostnameEntry, normalizeUA, reasonLabel, suggestHoneypotName, uaPatternError } from "./model";

describe("uaPatternError", () => {
  it("accepts what scanner.ValidateUAPattern accepts", () => {
    for (const p of ["l9scan", "nmap scripting engine", "go-http-client/1.1", "a(b)+c_d.e", "ab"]) expect(uaPatternError(p), p).toBeNull();
    expect(uaPatternError(normalizeUA("  BadBot "))).toBeNull();
  });

  it("rejects what it refuses", () => {
    for (const p of ["a", "-scan", " scan", "Scan", "bad*bot", "a".repeat(65), "bad;bot", ""]) expect(uaPatternError(p), p).toEqual(expect.any(String));
  });
});

describe("isHostnameEntry", () => {
  it("tells host names from addresses and CIDRs", () => {
    for (const v of ["home.example.org", "localhost", "my-dyn.ddns.net"]) expect(isHostnameEntry(v), v).toBe(true);
    for (const v of ["198.51.100.7", "198.51.100.0/24", "2001:db8::1", "2001:db8::/48", "::ffff:1.2.3.4", ""]) expect(isHostnameEntry(v), v).toBe(false);
  });
});

describe("reasonLabel", () => {
  it("names every reason", () => {
    const table: [string, string][] = [
      ["manual", "Manual"],
      ["auto", "Automatic"],
      ["rule:host_sweep", "Rule: Host sweep"],
      ["rule:user_agents", "Rule: Blocked user agents"],
      ["rule:rate_limit", "Rule: Ban on flooding"],
      ["fleet:manual", "Fleet: manual"],
      ["fleet:attack_paths", "Fleet: Attack paths"],
      ["honeypot:vpn-abcdef.example.com", "Honeypot: vpn-abcdef.example.com"],
      ["fleet:honeypot:vpn-abcdef.example.com", "Honeypot: vpn-abcdef.example.com"],
    ];
    for (const [r, want] of table) expect(reasonLabel(r), r).toBe(want);
  });
});

describe("suggestHoneypotName", () => {
  it("builds prefix-6letters.domain from the owner's domains", () => {
    for (let i = 0; i < 50; i++) {
      const name = suggestHoneypotName(["*.example.com", "shop.example.org"]);
      expect(name).toMatch(/^[a-z]+-[a-z]{6}\.(example\.com|shop\.example\.org)$/);
      expect(name).toMatch(/^(vpn|admin|git|backup|mail|dev|staging|db|portal|remote)-/);
    }
  });

  it("gives null without a domain", () => {
    expect(suggestHoneypotName([])).toBeNull();
    expect(suggestHoneypotName(["localhost"])).toBeNull();
  });
});
