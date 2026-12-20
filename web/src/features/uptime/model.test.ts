import { describe, expect, it } from "vitest";
import { defaultValues, expectedStatusError, formatUptime, icmpNoteFor, icmpSysctl, monitorInput, worstState } from "./model";

describe("expectedStatusError", () => {
  it("accepts codes and ranges", () => {
    expect(expectedStatusError("200-399,418")).toBeNull();
  });
  it("rejects what the server rejects", () => {
    expect(expectedStatusError("99")).toMatch(/100 to 599/);
    expect(expectedStatusError("200-")).not.toBeNull();
    expect(expectedStatusError("300-200")).toMatch(/backwards/);
    expect(expectedStatusError(Array.from({ length: 11 }, (_, i) => String(200 + i)).join(","))).toMatch(/10 parts/);
  });
});

describe("worstState", () => {
  it("picks the worst state", () => {
    expect(worstState(["up", "down"])).toBe("down");
    expect(worstState(["up", "pending"])).toBe("pending");
    expect(worstState(["paused", "paused"])).toBe("paused");
    expect(worstState([])).toBeNull();
  });
});

describe("formatUptime", () => {
  it("shows two decimals without trailing zeros", () => {
    expect(formatUptime(100)).toBe("100 %");
    expect(formatUptime(99.9549)).toBe("99.95 %");
    expect(formatUptime(null)).toBe("—");
  });
});

describe("monitorInput", () => {
  it("sends only the block of the selected type", () => {
    const v = defaultValues();
    v.name = "Database";
    v.type = "tcp";
    v.tcp = { host: "192.0.2.10", port: 5432 };
    const body = monitorInput(v);
    expect(body.tcp).toEqual({ host: "192.0.2.10", port: 5432 });
    expect(body.http).toBeUndefined();
  });
});

describe("icmpNoteFor", () => {
  it("names every instance that cannot ping", () => {
    expect(icmpNoteFor(["edge"])).toBe(`Ping is not available on edge: start its container with ${icmpSysctl}`);
    expect(icmpNoteFor(["edge", "home"])).toBe(`Ping is not available on edge, home: start their containers with ${icmpSysctl}`);
  });
});
