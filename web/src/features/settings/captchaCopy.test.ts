import { describe, expect, it } from "vitest";
import { afterCopy, autoSource, copyTargets, noCopy, secretSources, secretStateText, type CaptchaRow } from "./captchaCopy";

const npme: CaptchaRow = { id: "local", name: "npme", provider: "turnstile", siteId: "0xSITE", secretSet: true };
const hetzner: CaptchaRow = { id: "h", name: "Hetzner", provider: "none", siteId: "", secretSet: false };
const jaf: CaptchaRow = { id: "j", name: "JohnnyAndFred", provider: "none", siteId: "", secretSet: false };
const npme2: CaptchaRow = { id: "n2", name: "npme (2)", provider: "none", siteId: "", secretSet: false };
const all = [npme, hetzner, jaf, npme2];

describe("secretStateText", () => {
  it("groups the instances by state", () => {
    expect(secretStateText(all)).toBe("set on npme; not set on Hetzner, JohnnyAndFred and npme (2)");
    expect(secretStateText([npme, { ...hetzner, secretSet: true }])).toBe("set on all 2 instances");
    expect(secretStateText([hetzner, jaf])).toBe("not set on any of the 2 instances");
    expect(secretStateText([npme])).toBe("set");
    expect(secretStateText([hetzner])).toBe("not set");
  });
});

describe("secretSources", () => {
  it("needs provider, site key and secret", () => {
    expect(secretSources([npme, hetzner, { ...jaf, secretSet: true }, { ...npme2, secretSet: true, provider: "hcaptcha", siteId: " " }])).toEqual([npme]);
  });
});

describe("autoSource (preselect)", () => {
  it("preselects a source when a provider is turned on where no secret is stored", () => {
    const targets = all.map((r) => ({ ...r, provider: "turnstile" as const }));
    expect(autoSource(targets, secretSources(all), false)).toBe("local");
  });
  it("prefers a source with the same provider", () => {
    const h2: CaptchaRow = { id: "x", name: "x", provider: "hcaptcha", siteId: "s", secretSet: true };
    expect(autoSource([{ ...hetzner, provider: "hcaptcha" }], [npme, h2], false)).toBe("x");
  });
  it("nothing without a need, with a typed secret or without another source", () => {
    expect(autoSource(all, secretSources(all), false)).toBe("");
    const on = [{ ...hetzner, provider: "turnstile" as const }];
    expect(autoSource(on, secretSources(all), true)).toBe("");
    // the only source is the target itself
    expect(autoSource([{ ...npme, secretSet: false }], [npme], false)).toBe("");
  });
});

describe("copyTargets", () => {
  const targets = all.map((r) => ({ id: r.id, secretSet: r.secretSet, provider: r.provider }));
  it("explicit: every instance without a secret except the source", () => {
    expect(copyTargets(targets, "local", true, false)).toEqual(["h", "j", "n2"]);
  });
  it("preselected: only instances that get a provider", () => {
    const t = targets.map((x) => (x.id === "h" ? { ...x, provider: "turnstile" as const } : x));
    expect(copyTargets(t, "local", false, false)).toEqual(["h"]);
  });
  it("none with a typed secret, no source or no copy", () => {
    expect(copyTargets(targets, "local", true, true)).toEqual([]);
    expect(copyTargets(targets, "", true, false)).toEqual([]);
    expect(copyTargets(targets, noCopy, true, false)).toEqual([]);
  });
  it("one instance view: the selected instance gets the secret of another", () => {
    expect(copyTargets([{ id: "h", secretSet: false, provider: "none" }], "local", true, false)).toEqual(["h"]);
    expect(copyTargets([{ id: "h", secretSet: true, provider: "turnstile" }], "local", true, false)).toEqual([]);
  });
});

describe("afterCopy", () => {
  const copied = { provider: "turnstile", site_id: "0xSITE" };
  it("keeps the copied provider and site key unless the user changed them", () => {
    expect(afterCopy({ provider: "none", siteId: "" }, { provider: "none", siteId: "" }, copied)).toEqual({ provider: "turnstile", siteId: "0xSITE" });
    expect(afterCopy({ provider: "turnstile", siteId: "" }, { provider: "none", siteId: "" }, copied)).toEqual({ provider: "turnstile", siteId: "0xSITE" });
    expect(afterCopy({ provider: "hcaptcha", siteId: "own" }, { provider: "none", siteId: "" }, copied)).toEqual({ provider: "hcaptcha", siteId: "own" });
  });
});
