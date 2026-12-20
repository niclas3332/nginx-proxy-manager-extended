import { describe, expect, test } from "vitest";
import { loadMoreState, type PageEntry } from "./merge";

type Row = { t: number };
const entry = (id: string, items: number[], next: string, ok = true): PageEntry<Row> => ({
  id,
  name: id,
  state: "online",
  ok,
  items: items.map((t) => ({ t })),
  next,
});
const time = (x: Row) => x.t;

describe("loadMoreState", () => {
  test("the first page asks every instance with a start cursor", () => {
    expect(loadMoreState({ local: "a", b: "", c: "c1" }, [], time).next).toEqual({ local: "a", c: "c1" });
    expect(loadMoreState({ b: "" }, [], time).next).toBeUndefined();
  });

  test("later pages ask only instances whose loaded rows are all shown", () => {
    const pages = [[entry("local", [90, 80], "a2"), entry("c", [50, 40], "c2")]];
    // c's last row (40) is older than local's (80): c waits until local has loaded past it.
    expect(loadMoreState({ local: "a", c: "c1" }, pages, time).next).toEqual({ local: "a2" });
  });

  test("an instance that failed keeps its start cursor and is asked again", () => {
    const pages = [[entry("local", [90], ""), { ...entry("c", [], ""), ok: false, error: "instance_timeout" }]];
    const s = loadMoreState({ local: "a", c: "c1" }, pages, time);
    expect(s.next).toEqual({ c: "c1" });
    expect(s.sources.find((x) => x.id === "c")?.error).toBe("instance_timeout");
  });

  test("done when every instance answered its last page", () => {
    const pages = [[entry("local", [90], ""), entry("c", [70], "")]];
    expect(loadMoreState({ local: "a", c: "c1" }, pages, time).next).toBeUndefined();
  });
});
