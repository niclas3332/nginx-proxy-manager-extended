import { describe, expect, it } from "vitest";
import { isChunkLoadError } from "./errors";

describe("isChunkLoadError", () => {
  it("detects failed dynamic imports", () => {
    expect(
      isChunkLoadError(new TypeError("Failed to fetch dynamically imported module: https://example.com/assets/a-1.js")),
    ).toBe(true);
    expect(isChunkLoadError(new TypeError("Importing a module script failed."))).toBe(true);
  });
  it("ignores other errors", () => {
    expect(isChunkLoadError(new Error("Cannot read properties of undefined"))).toBe(false);
    expect(isChunkLoadError(new TypeError("Failed to fetch"))).toBe(false);
    expect(isChunkLoadError("Importing a module script failed.")).toBe(false);
  });
});
