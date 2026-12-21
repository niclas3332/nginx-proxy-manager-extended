import { expect, test } from "vitest";
import { applyFailure, applyTargets } from "./settingsOverview";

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
