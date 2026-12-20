import { describe, expect, test } from "vitest";
import { ikey, instancePath, instanceUrl, pathInstance } from "./instance";
import { selectionRef } from "./lists";
import { bannerLines } from "./model";

describe("instance paths and keys", () => {
  test("instancePath and ikey", () => {
    expect(instancePath(null, "/hosts/1")).toBe("/hosts/1");
    expect(instancePath("b", "/hosts/1")).toBe("/i/b/hosts/1");
    expect(ikey("b", ["hosts"])).toEqual(["i", "b", "hosts"]);
    expect(ikey(null, ["hosts"])).toEqual(["hosts"]);
  });
  test("instanceUrl goes through the proxy", () => {
    expect(instanceUrl(null, "/api/v1/apps/a/logs/stream")).toBe("/api/v1/apps/a/logs/stream");
    expect(instanceUrl("b c", "/api/v1/apps/a/logs/stream")).toBe("/api/v1/fleet/instances/b%20c/api/v1/apps/a/logs/stream");
  });
  test("pathInstance reads the instance of a detail route", () => {
    expect(pathInstance("/i/b/hosts/1")).toBe("b");
    expect(pathInstance("/hosts/1")).toBeNull();
    expect(pathInstance("/i/")).toBeNull();
  });
  test("selectionRef maps the selector value", () => {
    expect(selectionRef("all")).toBeUndefined();
    expect(selectionRef("local")).toBeNull();
    expect(selectionRef("b")).toBe("b");
  });
});

describe("bannerLines", () => {
  const now = Date.parse("2026-12-20T12:00:00Z");
  test("names the reason of every instance that is not online", () => {
    const lines = bannerLines(
      [
        { ref: null, id: "local", name: "here", state: "online" },
        { ref: "a", id: "a", name: "alpha", state: "offline", fetchedAt: "2026-12-20T11:58:00Z" },
        { ref: "b", id: "b", name: "beta", state: "version_mismatch" },
        { ref: "c", id: "c", name: "gamma", state: "stale", error: "instance_missing_scope" },
        { ref: "d", id: "d", name: "delta", state: "online", error: "missing_scope" },
        { ref: "e", id: "e", name: "eps", state: "online", error: "missing_scope" },
        { ref: "f", id: "f", name: "phi", state: "stale", error: "not_fetched" },
        { ref: "g", id: "g", name: "gee", state: "stale", error: "list_too_large", fetchedAt: "2026-12-20T11:00:00Z" },
        { ref: "h", id: "h", name: "eta", state: "online", error: "unauthenticated" },
      ],
      "hosts",
      now,
    );
    expect(lines).toEqual([
      "alpha is offline. Data from 2 minutes ago.",
      "beta runs another npme version: read-only from here until both run the same version.",
      "gamma does not give this controller the right to read hosts.",
      "You cannot see hosts of other instances (needs the read right on all resources).",
      "phi: no data yet.",
      "gee: hosts could not be fetched (larger than 8 MiB). Data from 1 hour ago.",
      "eta refused the controller's access — check the Fleet page.",
    ]);
  });
  test("stale data names its age", () => {
    expect(
      bannerLines([{ ref: "a", id: "a", name: "alpha", state: "stale", fetchedAt: "2026-12-20T11:57:00Z" }], "hosts", now),
    ).toEqual(["alpha: data from 3 minutes ago."]);
  });
});

test("pathInstance ignores a malformed escape", () => {
  expect(pathInstance("/i/%zz/hosts/1")).toBeNull();
  expect(pathInstance("/i/a%2Fb/hosts/1")).toBe("a/b");
});
