import { describe, expect, it } from "vitest";
import { changedKeys } from "./changes";

describe("changedKeys", () => {
  it("lists changed and added leaves as dotted paths", () => {
    expect(changedKeys({ a: 1, b: { c: 2 } }, { a: 1, b: { c: 3 }, d: 4 })).toEqual(["b.c", "d"]);
  });
  it("lists every leaf of after when before is undefined", () => {
    expect(changedKeys(undefined, { a: 1, b: { c: 2 } })).toEqual(["a", "b.c"]);
  });
});
