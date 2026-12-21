import { describe, expect, it } from "vitest";
import type { RulesView } from "./api";
import { firstErrorTab, ruleScope, scopeText, tabOfHash } from "./tabs";

const view = (name: string, rules: { id: string; enabled: boolean; off_here?: boolean }[]) =>
  ({ _instanceName: name, rules: rules.map((r) => ({ hits_24h: 0, blocks_24h: 0, off_here: false, ...r })) }) as unknown as RulesView & { _instanceName: string };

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

describe("ruleScope", () => {
  it("counts a rule turned off on an instance as off there", () => {
    const views = [view("a", [{ id: "host_sweep", enabled: true }]), view("b", [{ id: "host_sweep", enabled: true, off_here: true }]), view("c", [{ id: "host_sweep", enabled: true }])];
    const s = ruleScope(views, "host_sweep");
    expect(s).toMatchObject({ state: "mixed", off: ["b"], total: 3 });
    expect(scopeText(s)).toBe("On on 2 of 3 instances");
    expect(scopeText(ruleScope(views.slice(0, 1).concat(views[2]), "host_sweep"))).toBe("On · both instances");
  });
});
