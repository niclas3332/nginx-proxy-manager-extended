import { QueryClientProvider } from "@tanstack/react-query";
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { afterEach, describe, expect, it } from "vitest";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import { toMerged, useLiveFleet, useLivePages, useMergedList } from "./lists";
import { awaitingFirstAnswer } from "./merge";

// A fleet answer in which no instance gave data yet (live answers pending, cached lists not fetched) must leave the
// shared hooks pending (loading state, banner, asked again), never a success with an empty or undefined answer.
// Rendered on the server (no DOM in the test environment): the hooks read the pre-filled cache without fetching.

type Entry = { id: string; name: string; state: string; error?: string; body?: unknown };

function fillFleet() {
  queryClient.setQueryData(qk.me, { grants: [{ scope: "hosts:read", kind: "*", id: "*" }] });
  queryClient.setQueryData(qk.fleetInstances, {
    role: "controller",
    local: { name: "Controller" },
    instances: [
      { id: "i1", name: "One", state: "online" },
      { id: "i2", name: "Two", state: "online" },
    ],
  });
}

const pickItems = (b: unknown) => (b as { items?: { id: string }[] | null }).items ?? [];

/** Renders a component that runs hook and returns what it rendered as JSON. */
function run(hook: () => { pending: boolean; rows: number; banners: number; error?: boolean }) {
  const Probe = () => createElement("pre", null, JSON.stringify(hook()));
  const html = renderToString(createElement(QueryClientProvider, { client: queryClient }, createElement(Probe)));
  return JSON.parse(html.replace(/^<pre>|<\/pre>$/g, "").replace(/&quot;/g, '"')) as ReturnType<typeof hook>;
}

afterEach(() => queryClient.clear());

describe("awaitingFirstAnswer", () => {
  it("waits only while nothing answered and an instance is on its way", () => {
    expect(awaitingFirstAnswer([{ state: "pending", answered: false }, { state: "online", error: "instance_timeout", answered: false }])).toBe(true);
    expect(awaitingFirstAnswer([{ state: "stale", error: "not_fetched", answered: false }])).toBe(true);
    expect(awaitingFirstAnswer([{ state: "offline", error: "not_fetched", answered: false }])).toBe(false);
    expect(awaitingFirstAnswer([{ state: "pending", answered: false }, { state: "online", answered: true }])).toBe(false);
    expect(awaitingFirstAnswer([{ state: "online", error: "instance_timeout", answered: false }])).toBe(false);
    expect(awaitingFirstAnswer([])).toBe(false);
  });
});

describe("shared fleet hooks while no instance has answered", () => {
  const query = { range: "24h" };
  const liveKey = ["test-live", query];
  const fill = (entries: Entry[]) => {
    fillFleet();
    queryClient.setQueryData([...liveKey, "fleet", "all"], toMerged({ instances: entries } as never, pickItems));
  };
  const useLive = () => {
    const r = useLiveFleet("get-threats", query, pickItems, { key: liveKey });
    return { pending: r.query.isPending, rows: r.query.data?.length ?? -1, banners: r.instances?.length ?? 0, error: r.query.isError };
  };

  it("useLiveFleet: every entry pending stays pending with the instance states", () => {
    fill([
      { id: "local", name: "Controller", state: "pending" },
      { id: "i1", name: "One", state: "pending" },
      { id: "i2", name: "Two", state: "online", error: "instance_timeout" },
    ]);
    expect(run(useLive)).toEqual({ pending: true, rows: -1, banners: 3, error: false });
  });

  it("useLiveFleet: one answer is shown, the pending ones only in the banner", () => {
    fill([
      { id: "local", name: "Controller", state: "online", body: { items: [{ id: "a" }] } },
      { id: "i1", name: "One", state: "pending" },
      { id: "i2", name: "Two", state: "pending" },
    ]);
    expect(run(useLive)).toEqual({ pending: false, rows: 1, banners: 3, error: false });
  });

  it("useLiveFleet: every instance failed is an answer (empty list with banners), not a wait", () => {
    fill([
      { id: "local", name: "Controller", state: "online", error: "instance_timeout" },
      { id: "i1", name: "One", state: "offline", error: "instance_offline" },
    ]);
    expect(run(useLive)).toEqual({ pending: false, rows: 0, banners: 2, error: false });
  });

  it("useMergedList: lists not fetched yet of connected instances stay pending", () => {
    fillFleet();
    const local = { queryKey: ["test-list"] as const, queryFn: async () => [] as { id: string }[] };
    queryClient.setQueryData(
      ["test-list", "fleet", "all"],
      toMerged(
        {
          instances: [
            { id: "local", name: "Controller", state: "stale", error: "not_fetched" },
            { id: "i1", name: "One", state: "offline", error: "not_fetched" },
          ],
        } as never,
        pickItems,
      ),
    );
    const r = run(() => {
      const m = useMergedList({ op: "list-hosts", local, pick: pickItems });
      return { pending: m.query.isPending, rows: m.query.data?.length ?? -1, banners: m.instances?.length ?? 0 };
    });
    expect(r).toEqual({ pending: true, rows: -1, banners: 2 });
  });

  it("useLivePages: a first page without any answer stays pending", () => {
    fillFleet();
    const pageKey = ["test-pages"];
    queryClient.setQueryData([...pageKey, "fleet-pages", "all"], {
      pages: [
        {
          entries: [
            { id: "local", name: "Controller", state: "pending", ok: false, items: [], next: "" },
            { id: "i1", name: "One", state: "pending", ok: false, items: [], next: "" },
          ],
        },
      ],
      pageParams: [null],
    });
    const r = run(() => {
      const p = useLivePages("list-audit", {}, pickItems, () => 0, { key: pageKey });
      return { pending: p.query.isPending, rows: p.items.length, banners: p.instances?.length ?? 0 };
    });
    expect(r).toEqual({ pending: true, rows: 0, banners: 2 });
  });
});
