import { describe, expect, it } from "vitest";
import { can, type Grant } from "./grants";

describe("can", () => {
  it("kind * covers any host", () => {
    expect(can([{ scope: "hosts:write", kind: "*", id: "*" }], "hosts:write", "host", "x")).toBe(true);
  });
  it("host:* covers any host", () => {
    expect(can([{ scope: "hosts:read", kind: "host", id: "*" }], "hosts:read", "host", "abc")).toBe(true);
  });
  it("host:a does not cover host:b", () => {
    const grants: Grant[] = [{ scope: "hosts:read", kind: "host", id: "a" }];
    expect(can(grants, "hosts:read", "host", "a")).toBe(true);
    expect(can(grants, "hosts:read", "host", "b")).toBe(false);
  });
  it("kind * is covered only by kind *, not by host:*", () => {
    expect(can([{ scope: "hosts:read", kind: "host", id: "*" }], "hosts:read", "*")).toBe(false);
    expect(can([{ scope: "hosts:read", kind: "*", id: "*" }], "hosts:read", "*")).toBe(true);
  });
  it("wrong scope is false", () => {
    expect(can([{ scope: "hosts:read", kind: "*", id: "*" }], "hosts:write")).toBe(false);
  });
});
