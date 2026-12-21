import { describe, expect, it } from "vitest";
import { bytesOrDash, formatBytes, levelOf, percentOf, ramPercent } from "./format";

describe("percentOf", () => {
  it("is the share of the limit", () => {
    expect(percentOf(512, 1024)).toBe(50);
  });
  it("is null without a limit", () => {
    expect(percentOf(512, 0)).toBeNull();
  });
});

describe("ramPercent", () => {
  it("uses the container limit when set", () => {
    expect(ramPercent(256, 1024, 4096)).toBe(25);
  });
  it("falls back to the host total without a limit", () => {
    expect(ramPercent(1024, 0, 4096)).toBe(25);
  });
  it("is null without any total", () => {
    expect(ramPercent(1024, 0, 0)).toBeNull();
  });
});

describe("levelOf", () => {
  it("switches at 80 and 90", () => {
    expect(levelOf(79)).toBe("ok");
    expect(levelOf(80)).toBe("warn");
    expect(levelOf(89.9)).toBe("warn");
    expect(levelOf(90)).toBe("danger");
    expect(levelOf(null)).toBe("ok");
  });
});

describe("bytes", () => {
  it("formats sizes", () => {
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(0)).toBe("0 B");
  });
  it("shows a dash for an unknown size", () => {
    expect(bytesOrDash(2 ** 64)).toBe("—");
    expect(bytesOrDash(-1)).toBe("—");
    expect(bytesOrDash(1024)).toBe("1 KB");
  });
});
