import { describe, expect, it } from "vitest";
import { domainGroup, groupItems, groupNested, groupOptions, isGroupBy, otherGroup, splitGroupBy, streamsGroup } from "./domainGroup";

describe("domainGroup", () => {
  it("finds the registrable domain", () => {
    expect(domainGroup("grafana.local.example.com", "domain")).toBe("example.com");
    expect(domainGroup("www.shop.example.co.uk", "domain")).toBe("example.co.uk");
    expect(domainGroup("*.a.example.com", "domain")).toBe("example.com");
    expect(domainGroup("https://status.example.com:8443/health", "domain")).toBe("example.com");
  });
  it("drops the first label for the parent domain", () => {
    expect(domainGroup("grafana.local.example.com", "parent")).toBe("local.example.com");
    expect(domainGroup("a.b.c.example.com", "parent")).toBe("b.c.example.com");
    expect(domainGroup("*.dev.example.com", "parent")).toBe("dev.example.com");
    expect(domainGroup("example.com", "parent")).toBe("example.com");
    expect(domainGroup("www.example.co.uk", "parent")).toBe("example.co.uk");
    expect(domainGroup("example.co.uk", "parent")).toBe("example.co.uk");
  });
  it("has no group for IP addresses", () => {
    expect(domainGroup("192.0.2.10", "domain")).toBeNull();
    expect(domainGroup("http://192.0.2.10:8080/", "parent")).toBeNull();
    expect(domainGroup("2001:db8::1", "domain")).toBeNull();
    expect(domainGroup("http://[2001:db8::1]/", "domain")).toBeNull();
    expect(domainGroup("", "domain")).toBeNull();
  });
});

describe("groupItems", () => {
  it("sorts groups by name with Streams and Other last", () => {
    const groups = groupItems(["x", "y", "z", "w", "v"], (s) =>
      ({ x: otherGroup, y: "b.example", z: streamsGroup, w: "a.example", v: "b.example" })[s] ?? otherGroup,
    );
    expect(groups.map((g) => g.name)).toEqual(["a.example", "b.example", streamsGroup, otherGroup]);
    expect(groups[1].items).toEqual(["y", "v"]);
  });
});

describe("instance grouping", () => {
  type Row = { ref: string; name: string; domain: string };
  const rows: Row[] = [
    { ref: "b", name: "beta", domain: "x.example.org" },
    { ref: "local", name: "alpha", domain: "" },
    { ref: "local", name: "alpha", domain: "a.example.com" },
    { ref: "c", name: "alpha", domain: "a.example.com" },
    { ref: "b", name: "beta", domain: "y.example.org" },
  ];
  const outer = (r: Row) => ({ key: r.ref, name: r.name });
  const inner = (r: Row) => domainGroup(r.domain, "domain") ?? otherGroup;

  it("instance-domain groups nest", () => {
    const groups = groupNested(rows, outer, inner);
    expect(groups.map((g) => [g.key, g.name, g.items.length])).toEqual([
      ["c", "alpha", 1],
      ["local", "alpha", 2],
      ["b", "beta", 2],
    ]);
    expect(groups[1].groups.map((g) => [g.key, g.name, g.items.length])).toEqual([
      ["local/example.com", "example.com", 1],
      ["local/Other", otherGroup, 1],
    ]);
    expect(groups[2].groups.map((g) => g.key)).toEqual(["b/example.org"]);
    expect(groups[2].groups[0].items.map((r) => r.domain)).toEqual(["x.example.org", "y.example.org"]);
  });
  it("groups by instance alone without inner groups", () => {
    const groups = groupNested(rows, outer);
    expect(groups.map((g) => [g.key, g.groups.length])).toEqual([
      ["c", 0],
      ["local", 0],
      ["b", 0],
    ]);
  });
  it("offers the instance groupings only for a controller", () => {
    expect(groupOptions({ domain: true, instance: false }).map((o) => o.value)).toEqual(["none", "domain", "parent"]);
    expect(groupOptions({ domain: false, instance: true }).map((o) => o.value)).toEqual(["none", "instance"]);
    expect(groupOptions({ domain: true, instance: true }).map((o) => o.value)).toEqual([
      "none",
      "domain",
      "parent",
      "instance",
      "instance-domain",
      "instance-parent",
    ]);
    expect(isGroupBy("instance-parent")).toBe(true);
    expect(isGroupBy("instance-x")).toBe(false);
  });
  it("splits a grouping into its instance and domain parts", () => {
    expect(splitGroupBy("instance-parent")).toEqual({ instance: true, domain: "parent" });
    expect(splitGroupBy("instance")).toEqual({ instance: true, domain: null });
    expect(splitGroupBy("domain")).toEqual({ instance: false, domain: "domain" });
    expect(splitGroupBy("none")).toEqual({ instance: false, domain: null });
  });
});
