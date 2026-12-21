import { afterEach, describe, expect, test } from "vitest";
import { DEFAULT_STATE } from "../analytics/state";
import { REFUSED, requestsHref } from "../threats/api";
import {
  getHint,
  getSelection,
  hintShown,
  nextHint,
  resetSelectionStore,
  sectionPath,
  selectionOfSearch,
  setHint,
  setSelection,
  subscribeSelection,
  syncedSearch,
  viewSelection,
  withHint,
  withoutHint,
  withSelectionParam,
} from "./selection";

afterEach(() => resetSelectionStore());

describe("selection store", () => {
  test("starts from ?instance= of a URL; absent or empty is All", () => {
    expect(selectionOfSearch("?instance=b&q=x")).toBe("b");
    expect(selectionOfSearch("?instance=")).toBe("all");
    expect(selectionOfSearch("")).toBe("all");
  });

  test("only setSelection changes it; a new selection drops the hint and notifies", () => {
    let calls = 0;
    const off = subscribeSelection(() => calls++);
    setHint({ on: "b", path: "/hosts" });
    setSelection("local");
    expect(getSelection()).toBe("local");
    expect(getHint()).toBeNull();
    setSelection("local");
    expect(calls).toBe(2);
    off();
  });
});

describe("URL sync", () => {
  test("writes the selection into ?instance= and leaves an equal URL alone", () => {
    expect(syncedSearch("?q=x", "b", false)).toBe("?q=x&instance=b");
    expect(syncedSearch("?instance=b&q=x", "b", false)).toBeNull();
    expect(syncedSearch("?instance=b", "all", true)).toBe("");
  });

  test("a link with another ?instance= keeps the selection and becomes the hint", () => {
    expect(syncedSearch("?instance=b", "local", false)).toBe("?instance=local&on=b");
    // An explicit hint of the link wins; back/forward only rewrites.
    expect(syncedSearch("?instance=b&on=c", "local", false)).toBe("?instance=local&on=c");
    expect(syncedSearch("?instance=b", "local", true)).toBe("?instance=local");
  });

  test("a changed selection drops ?on=", () => {
    expect(syncedSearch("?instance=b&on=c", "b", false, true)).toBe("?instance=b");
    expect(syncedSearch("?on=c", "all", false, true)).toBe("");
    expect(withoutHint("?a=1&on=c")).toBe("?a=1");
  });
});

describe("hint", () => {
  test("withHint puts ?on= before the hash and skips All", () => {
    expect(withHint("/settings#crowdsec", "b")).toBe("/settings?on=b#crowdsec");
    expect(withHint("/hosts?q=x", "local")).toBe("/hosts?q=x&on=local");
    expect(withHint("/hosts", "all")).toBe("/hosts");
    expect(withHint("/hosts", undefined)).toBe("/hosts");
  });

  test("withSelectionParam carries the selection, All without", () => {
    expect(withSelectionParam("/hosts", "b")).toBe("/hosts?instance=b");
    expect(withSelectionParam("/hosts?instance=c#x", "all")).toBe("/hosts#x");
  });

  test("the hint stays on its page when the page drops ?on= from its URL, and ends on another page", () => {
    const h = nextHint("?on=b", "/analytics", null);
    expect(h).toEqual({ on: "b", path: "/analytics" });
    expect(nextHint("?range=7d", "/analytics", h)).toBe(h);
    expect(nextHint("", "/hosts", h)).toBeNull();
  });

  test("the banner shows only when the selection does not include the instance", () => {
    const known = (on: string) => on === "local" || on === "b";
    expect(hintShown("b", "all", known)).toBe(false);
    expect(hintShown("b", "b", known)).toBe(false);
    expect(hintShown("b", "local", known)).toBe(true);
    expect(hintShown("local", "b", known)).toBe(true);
    expect(hintShown("gone", "local", known)).toBe(false);
  });
});

test("sectionPath gives the list page of a /i/<id>/… detail page", () => {
  expect(sectionPath("/i/b/hosts/1")).toBe("/hosts");
  expect(sectionPath("/i/b/uptime/monitors/2/edit")).toBe("/uptime");
  expect(sectionPath("/i/b/system")).toBe("/system");
  expect(sectionPath("/i/b/wizard")).toBe("/");
  expect(sectionPath("/hosts/1")).toBeNull();
});

describe("instance filter of a page under All", () => {
  const known = (on: string) => on === "local" || on === "hetzner";

  test("a hint of this page narrows the view under All, never the chosen selection", () => {
    const h = { on: "hetzner", path: "/analytics/requests" };
    expect(viewSelection("all", h, "/analytics/requests", known)).toBe("hetzner");
    // Another page, an unknown instance or a chosen instance: the chosen selection.
    expect(viewSelection("all", h, "/hosts", known)).toBe("all");
    expect(viewSelection("all", { on: "gone", path: "/hosts" }, "/hosts", known)).toBe("all");
    expect(viewSelection("local", h, "/analytics/requests", known)).toBe("local");
    expect(viewSelection("all", null, "/analytics/requests", known)).toBe("all");
  });

  test("FleetThreats 'Hetzner: 500 refused' opens the requests narrowed to Hetzner while All stays chosen", () => {
    const href = requestsHref({ ...DEFAULT_STATE, traffic: "all" }, "24h", { conds: [REFUSED] }, "hetzner");
    const [pathname, search] = href.split("?");
    expect(pathname).toBe("/analytics/requests");
    expect(new URLSearchParams(search).get("instance")).toBeNull();
    // The sync leaves the URL alone (All has no ?instance=) and the page reads the hint.
    expect(syncedSearch(`?${search}`, "all", false)).toBeNull();
    const h = nextHint(`?${search}`, pathname, null);
    expect(viewSelection("all", h, pathname, known)).toBe("hetzner");
    // Removing the chip (or leaving the page) ends it.
    expect(viewSelection("all", nextHint(withoutHint(`?${search}`), pathname, null), pathname, known)).toBe("all");
    expect(viewSelection("all", nextHint("", "/hosts", h), "/hosts", known)).toBe("all");
  });
});
