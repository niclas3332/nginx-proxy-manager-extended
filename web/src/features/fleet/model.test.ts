import { describe, expect, it } from "vitest";
import { bannerLines, diskUnknown, healthProblems, stateLabel, type FleetHealth } from "./model";

const ok: FleetHealth = {
  apps_mode: false,
  certs_expiring_14d: 0,
  data_free_bytes: 50 * 1024 ** 3,
  last_reload_error: "",
  nginx_running: true,
  open_incidents: 0,
  version: "1.2.0",
};

describe("healthProblems", () => {
  it("reports nothing for a healthy instance", () => {
    expect(healthProblems(ok)).toEqual([]);
    expect(healthProblems(undefined)).toEqual([]);
  });
  it("lists every problem", () => {
    const p = healthProblems({ ...ok, nginx_running: false, last_reload_error: "x", data_free_bytes: 1000, certs_expiring_14d: 2 });
    expect(p).toHaveLength(4);
  });
  it("treats MaxUint64 disk space as unknown, not low", () => {
    const unknown = 2 ** 64 - 1 // MaxUint64 as JS delivers it;
    expect(diskUnknown(unknown)).toBe(true);
    expect(healthProblems({ ...ok, data_free_bytes: unknown })).toEqual([]);
    expect(diskUnknown(1000)).toBe(false);
  });
});

describe("stateLabel", () => {
  it("names states", () => {
    expect(stateLabel("version_mismatch")).toBe("Version mismatch");
    expect(stateLabel("online")).toBe("Online");
  });
});

describe("bannerLines of live answers", () => {
  const base = { ref: "i1", id: "i1", name: "edge" } as const;
  const at = new Date(2026, 11, 21, 17, 5, 9).getTime();
  it("says loading for a pending instance", () => {
    expect(bannerLines([{ ...base, state: "pending" }], "hosts")).toEqual(["edge: loading…"]);
  });
  it("shows the time of a stale answer", () => {
    expect(bannerLines([{ ...base, state: "online", stale: true, asOf: at }], "hosts")).toEqual(["edge: hosts as of 17:05:09, updating."]);
    expect(bannerLines([{ ...base, state: "offline", stale: true, asOf: at, error: "instance_offline" }], "hosts")).toEqual([
      "edge is offline. Data as of 17:05:09.",
    ]);
  });
  it("says nothing for a fresh answer", () => {
    expect(bannerLines([{ ...base, state: "online", asOf: at }], "hosts")).toEqual([]);
  });
});
