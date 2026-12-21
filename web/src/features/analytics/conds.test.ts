import { describe, expect, it } from "vitest";
import { decodeCond, encodeCond, opsFor, rawOnlyCond, type Cond } from "./conds";
import { parseState, toSearch } from "./state";

describe("filter conditions", () => {
  it("round trip with an escaped comma and backslash", () => {
    const c: Cond = { field: "path", op: "contains", values: ["/a,b", "c\\d", "e\\,f"] };
    const wire = encodeCond(c);
    expect(wire).toBe("path:contains:/a\\,b,c\\\\d,e\\\\\\,f");
    expect(decodeCond(wire)).toEqual(c);
  });

  it("a value may contain colons: only the first two split", () => {
    expect(decodeCond("user_agent:prefix:Mozilla/5.0 (X11: Linux)")).toEqual({ field: "user_agent", op: "prefix", values: ["Mozilla/5.0 (X11: Linux)"] });
  });

  it("normalizes like the API", () => {
    expect(decodeCond("country:not:de,fr")).toEqual({ field: "country", op: "not", values: ["DE", "FR"] });
    expect(decodeCond("domain:is:Example.COM")?.values).toEqual(["example.com"]);
    expect(decodeCond("method:is:post")?.values).toEqual(["POST"]);
    expect(decodeCond("status:between:400,0499")?.values).toEqual(["400", "499"]);
  });

  it("refuses bad conditions", () => {
    for (const s of ["path", "path:is", "nope:is:x", "country:contains:D", "path:is:", "status:between:500,400", "status:is:700", "ip:is:10.0.0.1/8", "device:is:phone", "asn:between:1"]) {
      expect(decodeCond(s)).toBeNull();
    }
  });

  it("raw-only and operators follow the API", () => {
    expect(rawOnlyCond({ field: "country", op: "not", values: ["DE"] })).toBe(false);
    expect(rawOnlyCond({ field: "domain", op: "contains", values: ["x"] })).toBe(false);
    expect(rawOnlyCond({ field: "path", op: "is", values: ["/"] })).toBe(true);
    expect(opsFor("path")).toEqual(["is", "not", "contains", "prefix"]);
    expect(opsFor("status")).toEqual(["is", "not", "between"]);
    expect(opsFor("ip")).toEqual(["is", "not"]);
  });

  it("legacy ?path=/x&country=DE gives two is conditions and the canonical URL", () => {
    const s = parseState(new URLSearchParams("path=/x&country=DE"));
    expect(s.conds).toEqual([
      { field: "path", op: "is", values: ["/x"] },
      { field: "country", op: "is", values: ["DE"] },
    ]);
    const sp = toSearch(s);
    expect(decodeURIComponent(sp.toString())).toBe("filter=path:is:/x&filter=country:is:DE");
    expect(parseState(sp)).toEqual(s);
  });
});
