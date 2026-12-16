import { describe, expect, it } from "vitest";
import { safeNext } from "./redirect";

describe("safeNext", () => {
  it.each([null, "//evil.example", "/\\evil.example", "https://evil.example", "hosts"])("%s → /", (v) => {
    expect(safeNext(v)).toBe("/");
  });
  it("keeps an in-app path with query", () => {
    expect(safeNext("/hosts?q=1")).toBe("/hosts?q=1");
  });
});
