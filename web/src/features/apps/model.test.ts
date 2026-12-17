import { describe, expect, it } from "vitest";
import { envBody, envValueError, formatBytes, markStored, stateTone, type EnvRow } from "./model";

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

describe("stored secrets", () => {
  const storedSecrets = new Set(["API_KEY"]);
  const secret = (name: string): EnvRow => ({ name, value: "", secret: true, stored: false });

  it("keeps a stored secret that was renamed and renamed back", () => {
    const rows = markStored([secret("API_KEY")], storedSecrets);
    expect(envValueError(rows[0], storedSecrets)).toBeNull();
    expect(envBody(rows).vars).toEqual([{ name: "API_KEY", secret: true }]);
  });

  it("asks for a value when a stored secret gets a new name", () => {
    const rows = markStored([secret("API_TOKEN")], storedSecrets);
    expect(envValueError(rows[0], storedSecrets)).toBe("Enter a value for this secret.");
    expect(() => envBody(rows)).toThrow();
  });

  it("keeps a stored secret whose Secret box was turned off and on again", () => {
    const off: EnvRow = { name: "API_KEY", value: "", secret: false, stored: false };
    const on = { ...off, secret: true };
    expect(envBody(markStored([on], storedSecrets)).vars).toEqual([{ name: "API_KEY", secret: true }]);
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
