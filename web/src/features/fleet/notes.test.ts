import { describe, expect, test } from "vitest";
import { bannerLines } from "./model";
import { coversAll, groupNotes, instanceSetLabel, instanceSetText, onInstancesText } from "./notes";

const appsOff = "Apps mode is off: start npme with NPME_APPS=on.";

describe("groupNotes", () => {
  test("shows a text once with every instance that has it", () => {
    const groups = groupNotes([
      { name: "npme", text: appsOff },
      { name: "Hetzner", text: appsOff },
      { name: "vicki", text: "Landlock is not available." },
      { name: "JAF", text: ` ${appsOff} ` },
    ]);
    expect(groups).toEqual([
      { text: appsOff, names: ["npme", "Hetzner", "JAF"] },
      { text: "Landlock is not available.", names: ["vicki"] },
    ]);
  });

  test("drops empty texts and names an instance once per text", () => {
    expect(
      groupNotes([
        { name: "npme", text: "" },
        { name: "npme", text: "x" },
        { name: "npme", text: "x" },
      ]),
    ).toEqual([{ text: "x", names: ["npme"] }]);
  });
});

describe("instance set labels", () => {
  test("every instance of the selection reads All instances", () => {
    const names = ["npme", "Hetzner", "vicki", "JAF"];
    expect(coversAll(names, 4)).toBe(true);
    expect(instanceSetLabel(names, 4)).toBe("All instances");
    expect(instanceSetText(names, 4)).toBe("all instances");
    expect(onInstancesText(names, 4)).toBe("On all instances");
  });

  test("a subset lists the names", () => {
    expect(instanceSetLabel(["npme", "Hetzner"], 4)).toBe("npme, Hetzner");
    expect(onInstancesText(["npme", "Hetzner"], 4)).toBe("On npme, Hetzner");
  });

  test("one instance or an unknown total is never All", () => {
    expect(instanceSetLabel(["npme"], 1)).toBe("npme");
    expect(instanceSetLabel(["npme", "Hetzner"], 0)).toBe("npme, Hetzner");
  });
});

describe("bannerLines groups instances with the same problem", () => {
  test("several offline instances are one line", () => {
    expect(
      bannerLines(
        [
          { ref: null, id: "local", name: "npme", state: "online" },
          { ref: "a", id: "a", name: "alpha", state: "offline" },
          { ref: "b", id: "b", name: "beta", state: "offline" },
        ],
        "hosts",
      ),
    ).toEqual(["alpha, beta are offline."]);
  });

  test("a problem on every instance names All instances", () => {
    expect(
      bannerLines(
        [
          { ref: null, id: "local", name: "npme", state: "pending" },
          { ref: "a", id: "a", name: "alpha", state: "pending" },
        ],
        "hosts",
      ),
    ).toEqual(["All instances: loading…"]);
  });
});
