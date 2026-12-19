import { describe, expect, it } from "vitest";
import { domainGroup, groupItems, otherGroup, streamsGroup } from "./domainGroup";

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
