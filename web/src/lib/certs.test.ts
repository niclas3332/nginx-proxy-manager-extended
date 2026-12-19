import { describe, expect, it } from "vitest";
import { certState, matchingCertificates, uncoveredDomains, type Certificate } from "./certs";

const now = Date.parse("2026-12-16T12:00:00Z");
const day = 24 * 3600 * 1000;

function cert(status: string, notAfter?: number): Certificate {
  return {
    id: "c1",
    name: "Shop",
    source: "acme",
    status,
    domains: ["example.com"],
    staging: false,
    expired: notAfter !== undefined && notAfter <= now,
    failures: 0,
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    not_after: notAfter === undefined ? undefined : new Date(notAfter).toISOString(),
  };
}

describe("certState", () => {
  it("pending and failed come from the status", () => {
    expect(certState(cert("pending"), now)).toBe("pending");
    expect(certState(cert("failed"), now)).toBe("failed");
  });
  it("valid, expiring and expired come from not_after", () => {
    expect(certState(cert("valid", now + 80 * day), now)).toBe("valid");
    expect(certState(cert("valid", now + 10 * day), now)).toBe("expiring");
    expect(certState(cert("valid", now - day), now)).toBe("expired");
  });
});

describe("uncoveredDomains", () => {
  it("a wildcard covers exactly one more label, like the server", () => {
    const c = ["*.example.com", "shop.example.org"];
    expect(uncoveredDomains(c, ["a.example.com", "A.Example.com", "*.example.com", "shop.example.org", ""])).toEqual([]);
    expect(uncoveredDomains(c, ["example.com", "b.a.example.com", "www.example.org", "*.example.org"])).toEqual([
      "example.com",
      "b.a.example.com",
      "www.example.org",
      "*.example.org",
    ]);
  });
});

describe("matchingCertificates", () => {
  const c = (name: string, domains: string[], status = "valid", staging = false): Certificate => ({
    ...cert(status, status === "valid" ? now + 80 * day : undefined),
    id: name,
    name,
    domains,
    staging,
  });
  const certs = [
    c("wild", ["*.example.com"]),
    c("shop", ["shop.example.com"]),
    c("dev", ["*.dev.example.com"]),
    c("shop-pending", ["shop.example.com", "www.example.com"], "pending"),
    c("shop-failed", ["shop.example.com"], "failed"),
    c("shop-test", ["shop.example.com"], "valid", true),
  ];
  const names = (domains: string[]) => matchingCertificates(certs, domains, now).map((x) => x.name);

  it("exact names before wildcards, valid before pending, trusted before test certificates; never failed ones", () => {
    expect(names(["shop.example.com"])).toEqual(["shop", "wild", "shop-pending", "shop-test"]);
  });
  it("a wildcard covers one label only: sub-sub-domains need the deeper wildcard", () => {
    expect(names(["a.dev.example.com"])).toEqual(["dev"]);
    expect(names(["x.y.dev.example.com"])).toEqual([]);
    expect(names(["example.com"])).toEqual([]);
  });
  it("every domain must be covered", () => {
    expect(names(["shop.example.com", "www.example.com"])).toEqual(["wild", "shop-pending"]);
    expect(names(["shop.example.com", "a.dev.example.com"])).toEqual([]);
    expect(names(["", " "])).toEqual([]);
  });
});
