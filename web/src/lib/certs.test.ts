import { describe, expect, it } from "vitest";
import { certState, uncoveredDomains, type Certificate } from "./certs";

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
