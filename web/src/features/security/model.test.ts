import { describe, expect, it } from "vitest";
import { fixHint, highestSeverity, parseTarget, safeLink, severityRank } from "./model";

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
