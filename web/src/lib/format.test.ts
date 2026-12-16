import { describe, expect, it } from "vitest";
import { deltaPercent, formatBytes } from "./format";

describe("format", () => {
  it("formatBytes", () => {
    expect(formatBytes(1536)).toBe("1.5 KB");
  });
  it("deltaPercent", () => {
    expect(deltaPercent(150, 100)).toBe(50);
    expect(deltaPercent(1, 0)).toBeNull();
  });
});
