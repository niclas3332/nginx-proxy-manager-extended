import { describe, expect, it } from "vitest";
import { canDownload, restoreStep } from "./model";

describe("canDownload", () => {
  it("needs config:export-secrets on all resources", () => {
    expect(canDownload([{ scope: "config:export-secrets", kind: "*", id: "*" }])).toBe(true);
    expect(canDownload([{ scope: "hosts:read", kind: "*", id: "*" }])).toBe(false);
    expect(canDownload([{ scope: "config:export-secrets", kind: "host", id: "a" }])).toBe(false);
  });
  it("is false without grants", () => {
    expect(canDownload(undefined)).toBe(false);
  });
});

describe("restoreStep", () => {
  it("maps the server states to views", () => {
    expect(restoreStep({ state: "preparing" })).toBe("prepare");
    expect(restoreStep({ state: "ready" })).toBe("summary");
    expect(restoreStep({ state: "restarting" })).toBe("restart");
    expect(restoreStep({ state: "failed" })).toBe("failed");
  });
  it("is idle without a restore", () => {
    expect(restoreStep({ state: "none" })).toBe("idle");
    expect(restoreStep(undefined)).toBe("idle");
  });
});
