import { describe, expect, it } from "vitest";
import { fixHint, highestSeverity, mergeOverviews, parseTarget, safeLink, severityRank, targetParam } from "./model";

describe("security model", () => {
  it("finds the highest severity", () => {
    expect(highestSeverity({ high: 2, low: 1 })).toBe("high");
    expect(highestSeverity({})).toBeNull();
    expect(highestSeverity({ critical: 0, low: 0 })).toBeNull();
  });

  it("ranks unknown like medium", () => {
    expect(severityRank("unknown")).toBe(severityRank("medium"));
  });

  it("words the fix hint", () => {
    expect(fixHint("lodash", "4.17.21")).toBe("Update lodash to 4.17.21 or later.");
    expect(fixHint("x", "")).toBe("No fixed version yet.");
  });

  it("only links http(s) URLs", () => {
    expect(safeLink("javascript:alert(1)")).toBeNull();
    expect(safeLink("https://osv.dev/x")).toBe("https://osv.dev/x");
  });

  it("parses the target parameter", () => {
    expect(parseTarget("site:shop")).toEqual({ kind: "site", id: "shop" });
    expect(parseTarget("host:x")).toBeNull();
    expect(parseTarget(null)).toBeNull();
  });
});

describe("targets of several instances", () => {
  it("names the instance in the target parameter and reads it back", () => {
    expect(targetParam("i2", "site", "s1", true)).toBe("i2:site:s1");
    expect(targetParam(null, "site", "s1", true)).toBe("local:site:s1");
    expect(targetParam(null, "site", "s1", false)).toBe("site:s1");
    expect(parseTarget("i2:site:s1")).toEqual({ kind: "site", id: "s1", instance: "i2" });
    expect(parseTarget("local:app:a1")).toEqual({ kind: "app", id: "a1", instance: null });
    expect(parseTarget("i2:host:x")).toBeNull();
    expect(parseTarget("i2:i3:site:s1")).toBeNull();
  });

  it("adds the counts of the overviews and keeps the newest scan", () => {
    const o = (counts: Record<string, number>, last: string | undefined, targets: number) => ({
      counts,
      enabled: true,
      forced_off: false,
      stored_invalid: false,
      stale: false,
      last_success_at: last,
      targets: Array.from({ length: targets }, () => ({ preview: "" })),
    });
    const m = mergeOverviews([o({ high: 2, low: 1 }, "2026-12-18T10:00:00Z", 2), o({ high: 1, critical: 1 }, "2026-12-19T10:00:00Z", 1), o({}, undefined, 0)]);
    expect(m.counts).toEqual({ critical: 1, high: 3, medium: 0, low: 1, unknown: 0 });
    expect(m.last_success_at).toBe("2026-12-19T10:00:00Z");
    expect(m.targets).toBe(3);
  });
});
