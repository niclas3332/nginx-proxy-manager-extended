import { describe, expect, it } from "vitest";
import { shellQuote } from "./shell";

describe("shellQuote", () => {
  it("keeps safe words and quotes the rest", () => {
    expect(shellQuote("https://npme.example.com:8443")).toBe("https://npme.example.com:8443");
    expect(shellQuote("edge-1")).toBe("edge-1");
    expect(shellQuote("Berlin office")).toBe("'Berlin office'");
    expect(shellQuote("it's $HOME")).toBe(`'it'\\''s $HOME'`);
    expect(shellQuote("")).toBe("''");
  });
});
