import { describe, expect, it } from "vitest";
import { pushNewest } from "./ring";

describe("pushNewest", () => {
  it("puts the newest item first", () => {
    expect(pushNewest([2, 1], 3, 5)).toEqual([3, 2, 1]);
  });

  it("keeps at most max items, dropping the oldest", () => {
    let list: number[] = [];
    for (let i = 1; i <= 5; i++) list = pushNewest(list, i, 3);
    expect(list).toEqual([5, 4, 3]);
  });

  it("returns a new array and leaves the input unchanged", () => {
    const list = [1];
    const next = pushNewest(list, 2, 3);
    expect(next).not.toBe(list);
    expect(list).toEqual([1]);
  });
});
