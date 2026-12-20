import { describe, expect, it } from "vitest";
import {
  defaultValues,
  entryInstance,
  entryMonitorInstance,
  expectedStatusError,
  formatUptime,
  icmpNoteFor,
  icmpSysctl,
  monitorInput,
  remoteEntryNote,
  worstState,
} from "./model";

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

describe("status page entry instance", () => {
  // Refs as on the controller: null = the controller, else an instance ID.
  const cases: [page: string | null, monitor: string | null, instance: string | undefined][] = [
    [null, null, undefined], // page and monitor on the controller: local entry
    [null, "b", "b"], // page on the controller, monitor on instance b
    ["a", "a", undefined], // page and monitor on instance a: local entry
    ["a", null, "controller"], // page on instance a, monitor on the controller
    ["a", "b", "b"], // page on instance a, monitor on instance b
  ];
  it.each(cases)("page %s, monitor %s → %s", (page, monitor, instance) => {
    expect(entryInstance(page, monitor)).toBe(instance);
    expect(entryMonitorInstance(page, instance)).toBe(monitor);
  });
});

describe("remoteEntryNote", () => {
  it("puts feed errors in plain words", () => {
    expect(remoteEntryNote({ error: "monitor_not_found" }, "Hetzner")).toEqual({ text: "Monitor not found on Hetzner", problem: true });
    expect(remoteEntryNote({ error: "instance_offline" }, "Hetzner").text).toBe("Instance offline: no data yet");
    expect(remoteEntryNote({}, "Hetzner").problem).toBe(false);
  });
});

describe("monitorInput check_from", () => {
  it("sends the locations only for types that can check from other instances", () => {
    const v = defaultValues();
    v.checkFrom = { mode: "selected", instances: ["local", "b"] };
    v.downRule = "majority";
    expect(monitorInput(v)).toMatchObject({ check_from: { mode: "selected", instances: ["local", "b"] }, down_rule: "majority" });
    v.type = "passive";
    expect(monitorInput(v).check_from).toBeUndefined();
  });
});
