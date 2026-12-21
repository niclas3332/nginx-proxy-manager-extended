import { describe, expect, it } from "vitest";
import { firstErrorTab, tabOfHash } from "./tabs";

describe("tabOfHash", () => {
  it("opens the tab of a tab name or a rule ID", () => {
    expect(tabOfHash("#user_agents", false)).toBe("user_agents");
    expect(tabOfHash("#host_sweep", false)).toBe("blocking");
    expect(tabOfHash("#rate_limit", false)).toBe("dos");
    expect(tabOfHash("", false)).toBe("blocking");
    expect(tabOfHash("#nonsense", true)).toBe("blocking");
  });

  it("opens the fleet tabs only under All", () => {
    expect(tabOfHash("#sharing", true)).toBe("sharing");
    expect(tabOfHash("#sharing", false)).toBe("blocking");
  });
});

describe("firstErrorTab", () => {
  it("picks the first form tab in tab order that holds an invalid field", () => {
    expect(firstErrorTab(["rr_rate", "ua_custom"])).toBe("user_agents");
    expect(firstErrorTab(["threshold", "rl_threshold"])).toBe("blocking");
    expect(firstErrorTab([])).toBeNull();
  });
});
