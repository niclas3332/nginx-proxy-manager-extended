import { describe, expect, it } from "vitest";
import { lifetimeOptions, preselect, redirectHost } from "./consent";

const known = new Set(["hosts:read", "hosts:write", "hosts:delete", "sites:read", "uptime:read"]);
const sensitive = new Set(["hosts:delete"]);
const preset = ["hosts:read", "hosts:write", "hosts:delete", "uptime:read"];

describe("preselect", () => {
  it("does not preselect sensitive scopes", () => {
    expect(preselect(["hosts:read", "hosts:delete"], known, sensitive, preset)).toEqual(["hosts:read"]);
  });
  it("drops unknown scopes", () => {
    expect(preselect(["hosts:read", "nope:read"], known, sensitive, preset)).toEqual(["hosts:read"]);
  });
  it("uses the AI agent preset when nothing known was requested", () => {
    expect(preselect([], known, sensitive, preset)).toEqual(["hosts:read", "hosts:write", "uptime:read"]);
    expect(preselect(["nope:read"], known, sensitive, preset)).toEqual(["hosts:read", "hosts:write", "uptime:read"]);
  });
});

describe("redirectHost", () => {
  it("shows host and port of web and loopback addresses", () => {
    expect(redirectHost("http://127.0.0.1:33418/callback")).toBe("127.0.0.1:33418");
    expect(redirectHost("https://client.example.com/cb?x=1")).toBe("client.example.com");
  });
  it("shows the scheme of a custom-scheme address", () => {
    expect(redirectHost("cursor://anysphere.cursor/oauth")).toBe("cursor");
    expect(redirectHost("com.example.app:/cb")).toBe("com.example.app");
  });
  it("returns an empty string for something that is no URL", () => {
    expect(redirectHost("not a url")).toBe("");
  });
});

describe("lifetimeOptions", () => {
  it("offers 1 to 365 days with 90 days as the default", () => {
    expect(lifetimeOptions.every((o) => o.days >= 1 && o.days <= 365)).toBe(true);
    expect(lifetimeOptions.filter((o) => o.default).map((o) => o.days)).toEqual([90]);
  });
});
