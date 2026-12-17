import { describe, expect, it } from "vitest";
import { parsePatternLines, patternError } from "./patterns";

describe("patternError", () => {
  it("accepts valid patterns", () => {
    expect(patternError("/wp-login.php")).toBeNull();
    expect(patternError("*admin*")).toBeNull();
  });

  it("rejects invalid patterns", () => {
    for (const p of ["wp-login", "/a*b", "**", "/a b", "/" + "a".repeat(200)]) {
      expect(patternError(p), p).toEqual(expect.any(String));
    }
  });
});

describe("parsePatternLines", () => {
  it("skips blank lines, lowercases and numbers errors by line", () => {
    const r = parsePatternLines("/A\n\n bad\n");
    expect(r.patterns).toEqual(["/a"]);
    expect(r.errors).toHaveLength(1);
    expect(r.errors[0].line).toBe(3);
  });
});
