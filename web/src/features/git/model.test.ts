import { describe, expect, it } from "vitest";
import { overridesBody, previewUrl, providerOf, webhookSteps } from "./model";

describe("overridesBody", () => {
  it("sends null for fields without an override and the value (also empty) for switched-on fields", () => {
    const b = overridesBody({ build_command: true }, { build_command: "", output_dir: "ignored" });
    expect(b.build_command).toBe("");
    expect(Object.entries(b).filter(([k, v]) => k !== "build_command" && v !== null)).toEqual([]);
    expect(Object.keys(b)).toHaveLength(9);
  });
});

describe("providerOf", () => {
  it("reads the host of https, ssh and scp-style URLs", () => {
    expect(providerOf("git@github.com:o/r.git")).toBe("github");
    expect(providerOf("https://gitlab.com/o/r")).toBe("gitlab");
    expect(providerOf("https://codeberg.org/o/r")).toBe("gitea");
    expect(providerOf("ssh://git@git.example.test/o/r")).toBe("other");
    expect(providerOf("")).toBe("other");
  });
});

describe("webhookSteps", () => {
  it("names the content type for GitHub", () => {
    expect(webhookSteps("github").join("\n")).toContain("application/json");
  });
});

describe("previewUrl", () => {
  it("puts the slug in place of the wildcard", () => {
    expect(previewUrl("feat", "*.preview.example.com")).toBe("https://feat.preview.example.com/");
  });
});
