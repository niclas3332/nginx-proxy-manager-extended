import { describe, expect, it } from "vitest";
import { lanTextError, parseLANText } from "../dns/LANAddressesCard";
import { cidrIsLocal, lanAddrs, networkIsLocal, verdictHint, type DNSCheckResult, type LANInfo } from "./dnsHint";

const res = (r: Partial<DNSCheckResult>): DNSCheckResult => ({
  domain: "npme.local.example.com",
  checked: "npme.local.example.com",
  expect: "lan",
  verdict: "none",
  records: [],
  other: [],
  zone: "example.com",
  nameservers: "",
  source: "dns",
  cloudflare_proxied: false,
  ...r,
});

const pub = ["203.0.113.10"];
const lan: LANInfo = { addrs: ["192.168.1.9"], known: true };
const unknown: LANInfo = { addrs: [], known: false };

describe("verdictHint for a host only for your network", () => {
  it("is fine when the domain points to the LAN address", () => {
    expect(verdictHint(res({ verdict: "points_here", records: ["192.168.1.9"] }), pub, lan)).toEqual({
      tone: "ok",
      text: "Points to this npme in your network",
    });
  });
  it("warns, not red, for another private address", () => {
    expect(verdictHint(res({ verdict: "lan_other", records: ["192.168.1.20"] }), pub, lan)).toEqual({
      tone: "warn",
      text: "Points to 192.168.1.20 in your network; npme cannot confirm it is this server",
    });
  });
  it("is red for a public address and names the LAN address, never the public one", () => {
    const h = verdictHint(res({ verdict: "not_local", records: ["203.0.113.10"] }), pub, lan);
    expect(h).toEqual({
      tone: "danger",
      text: "Points to 203.0.113.10 — this host is only for your network, point it to the LAN address 192.168.1.9",
    });
  });
  it("tells to turn Cloudflare's proxy off", () => {
    const h = verdictHint(res({ verdict: "not_local", records: ["192.168.1.9"], source: "cloudflare_api", cloudflare_proxied: true }), pub, lan);
    expect(h.tone).toBe("danger");
    expect(h.text).toMatch(/^Cloudflare proxies it, and Cloudflare cannot reach a LAN address — turn the proxy off and point it to the LAN address 192\.168\.1\.9$/);
  });
  it("gives a hint and no red cross without a known LAN address", () => {
    expect(verdictHint(res({ verdict: "resolves", records: ["192.168.1.9"] }), pub, unknown)).toEqual({
      tone: "muted",
      text: "Points to 192.168.1.9; npme does not know the LAN address of this server to compare — set it on the DNS page (LAN addresses)",
    });
    expect(verdictHint(res({ verdict: "not_local", records: ["203.0.113.10"] }), pub, unknown).tone).toBe("warn");
    expect(verdictHint(res({ verdict: "none" }), pub, lan).text).toBe("No record yet — point it to the LAN address 192.168.1.9");
  });
  it("keeps the public texts for public hosts", () => {
    expect(verdictHint(res({ expect: "public", verdict: "elsewhere", records: ["192.168.1.9"] }), pub, lan).text).toBe(
      "Points to 192.168.1.9 — set an A record to 203.0.113.10",
    );
  });
});

describe("networkIsLocal", () => {
  it("follows the modes and the CIDRs of custom networks", () => {
    expect(networkIsLocal({ mode: "local" })).toBe(true);
    expect(networkIsLocal({ mode: "vpn" })).toBe(true);
    expect(networkIsLocal({ mode: "everyone" })).toBe(false);
    expect(networkIsLocal({ mode: "custom", cidrs: ["192.168.1.0/24", "fd00::/8"] })).toBe(true);
    expect(networkIsLocal({ mode: "custom", cidrs: ["192.168.1.0/24", "203.0.113.0/24"] })).toBe(false);
    expect(networkIsLocal({ mode: "custom", network_ids: ["n1"] }, [{ id: "n1", cidrs: ["10.0.0.0/8"] }])).toBe(true);
    expect(networkIsLocal({ mode: "custom", network_ids: ["missing"] }, [])).toBe(false);
    expect(cidrIsLocal("192.168.0.0/15")).toBe(false);
    expect(cidrIsLocal("100.64.0.0/10")).toBe(true);
  });
  it("orders LAN addresses IPv4 first", () => {
    expect(lanAddrs([{ addr: "fd00::9" }, { addr: "192.168.1.9" }])).toEqual(["192.168.1.9", "fd00::9"]);
  });
});

describe("LAN address input", () => {
  it("reads a comma or space separated list", () => {
    expect(parseLANText("192.168.1.9, fd00::9  192.168.1.9")).toEqual(["192.168.1.9", "fd00::9"]);
    expect(lanTextError("192.168.1.9, nas")).toBe("nas is not an IP address.");
    expect(lanTextError("")).toBeUndefined();
  });
});
