import { expect, test } from "vitest";
import { applyFailure, applyTargets, settingRows, type SettingField } from "./settingsOverview";

type S = { days: number; on: boolean };

const items = [
  { days: 7, on: true, _instance: null, _instanceName: "ctl" },
  { days: 7, on: false, _instance: "a", _instanceName: "alpha" },
];

test("equal values are shown once, different ones per instance", () => {
  const fields: SettingField<S>[] = [
    { label: "Days", text: (s) => `${s.days} days`, shared: true },
    { label: "On", text: (s) => (s.on ? "on" : "off") },
  ];
  const rows = settingRows(fields, items);
  expect(rows[0]).toMatchObject({ label: "Days", shared: true, same: "7 days" });
  expect(rows[1]).toMatchObject({ same: null, per: [{ name: "ctl", text: "on" }, { name: "alpha", text: "off" }] });
});

test("apply skips the source, offline, read-only, unreadable and unauthorised instances", () => {
  const targets = applyTargets(
    [
      { ref: null, id: "local", name: "ctl", state: "online" },
      { ref: "a", id: "a", name: "alpha", state: "online" },
      { ref: "b", id: "b", name: "beta", state: "offline" },
      { ref: "c", id: "c", name: "gamma", state: "version_mismatch" },
      { ref: "d", id: "d", name: "delta", state: "online", error: "instance_missing_scope" },
      { ref: "e", id: "e", name: "eps", state: "online", error: "analytics_unavailable" },
    ],
    new Set(["local", "a"]),
    "local",
  );
  expect(targets.map((t) => [t.id, t.skip ?? ""])).toEqual([
    ["a", ""],
    ["b", "offline"],
    ["c", "read-only: runs another npme version"],
    ["d", "missing rights"],
    ["e", "settings not readable (analytics_unavailable)"],
  ]);
  expect(applyFailure({ status: 403, code: "forbidden", detail: "no" }).skipped).toBe(true);
  expect(applyFailure({ status: 422, code: "invalid_input", detail: "bad" })).toEqual({ skipped: false, text: "bad" });
});
