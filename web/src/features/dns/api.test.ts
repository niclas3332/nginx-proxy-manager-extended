import { describe, expect, it } from "vitest";
import { keeperRow, recordOrigin, zoneOf, type DNSRecord } from "./api";

describe("zoneOf", () => {
  const zones = [{ name: "example.com" }, { name: "dev.example.com" }];
  it("picks the longest zone (a delegated sub-zone wins)", () => {
    expect(zoneOf("a.dev.example.com", zones)?.name).toBe("dev.example.com");
    expect(zoneOf("*.Shop.Example.com.", zones)?.name).toBe("example.com");
    expect(zoneOf("example.com", zones)?.name).toBe("example.com");
    expect(zoneOf("example.net", zones)).toBeUndefined();
  });
});

describe("recordOrigin", () => {
  const base = { tunnel: false, host_id: "", managed: false } as unknown as DNSRecord;
  it("tells tunnel, host, npme and other records apart", () => {
    expect(recordOrigin({ ...base, tunnel: true, managed: true })).toBe("tunnel");
    expect(recordOrigin({ ...base, host_id: "h1", managed: true })).toBe("host");
    expect(recordOrigin({ ...base, managed: true })).toBe("npme");
    expect(recordOrigin(base)).toBe("other");
  });
});

describe("keeperRow", () => {
  const base = { tunnel: false, managed: false } as unknown as DNSRecord;
  it("picks the copy of the instance that keeps the record", () => {
    const other = { ...base, other_installation: true, installation: "0123456789abcdef" };
    const mine = { ...base, managed: true, host_id: "h1", installation: "0123456789abcdef" };
    expect(keeperRow([other, mine])).toBe(mine);
    expect(keeperRow([other])).toBe(other);
    expect(recordOrigin(other)).toBe("other_npme");
  });
});
