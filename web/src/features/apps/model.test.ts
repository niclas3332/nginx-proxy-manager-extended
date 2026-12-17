import { describe, expect, it } from "vitest";
import { envBody, formatBytes, stateTone } from "./model";

describe("envBody", () => {
  it("keeps a stored secret without value and sends a typed secret with value", () => {
    const body = envBody([
      { name: "KEEP", value: "", secret: true, stored: true },
      { name: "NEW", value: "fake-secret", secret: true, stored: true },
      { name: "MODE", value: "x", secret: false, stored: false },
    ]);
    expect(body.vars).toEqual([
      { name: "KEEP", secret: true },
      { name: "NEW", value: "fake-secret", secret: true },
      { name: "MODE", value: "x", secret: false },
    ]);
    expect("value" in body.vars[0]).toBe(false);
  });

  it("throws on duplicate names", () => {
    const row = { name: "A", value: "1", secret: false, stored: false };
    expect(() => envBody([row, { ...row, value: "2" }])).toThrow();
  });
});

describe("stateTone", () => {
  it("marks a crashed app as bad", () => {
    expect(stateTone("crashed")).toBe("bad");
  });
});

describe("formatBytes", () => {
  it("uses 1024-based units", () => {
    expect(formatBytes(1536)).toBe("1.5 KB");
  });
});
