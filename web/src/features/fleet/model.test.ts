import { describe, expect, it } from "vitest";
import { diskUnknown, healthProblems, stateLabel, type FleetHealth } from "./model";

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
