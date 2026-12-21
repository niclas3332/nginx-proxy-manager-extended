import { QueryClientProvider } from "@tanstack/react-query";
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { afterEach, describe, expect, it } from "vitest";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import { TopTable } from "./components/TopTable";
import { DEFAULT_STATE, apiParams } from "./state";

// The cache as a sidebar click to Analytics finds it on a controller under All: the user, the instance list and the
// fleet live answer of a top list in which no instance answered within the controller's budget (state pending, no
// body, no error). Rendered on the server (no DOM in the test environment): useQuery reads the cache without fetching.

const now = 1_766_300_000_000;

function fillCache(entries: { id: string; name: string; state: string; error?: string }[]) {
  queryClient.setQueryData(qk.me, { grants: [{ scope: "analytics:read", kind: "*", id: "*" }] });
  queryClient.setQueryData(qk.fleetInstances, {
    role: "controller",
    local: { name: "Controller" },
    instances: [
      { id: "i1", name: "One", state: "online" },
      { id: "i2", name: "Two", state: "online" },
      { id: "i3", name: "Three", state: "online" },
    ],
  });
  const query = { ...apiParams(DEFAULT_STATE, now), limit: "10" };
  // The data get-fleet-live leaves under the fleet key (lists.ts toMerged): items of the entries with a body, and the state of every entry.
  queryClient.setQueryData([...qk.analyticsQuery("top/domains", query), "fleet", "all"], {
    items: [],
    instances: entries.map((e) => ({ ref: e.id === "local" ? null : e.id, ...e })),
  });
}

const render = () =>
  renderToString(
    createElement(QueryClientProvider, { client: queryClient }, createElement(TopTable, { dimension: "domains", state: DEFAULT_STATE, now, onChange: () => {}, rawBlocked: () => null })),
  );

afterEach(() => queryClient.clear());

describe("analytics card of a fleet in which no instance has answered yet", () => {
  it("renders the loading state, not a crash", () => {
    fillCache([
      { id: "local", name: "Controller", state: "pending" },
      { id: "i1", name: "One", state: "pending" },
      { id: "i2", name: "Two", state: "pending" },
      { id: "i3", name: "Three", state: "pending" },
    ]);
    const html = render();
    expect(html).toContain('aria-label="Loading"');
  });

  it("an instance that failed and the others still pending stays loading", () => {
    fillCache([
      { id: "local", name: "Controller", state: "pending" },
      { id: "i1", name: "One", state: "online", error: "instance_timeout" },
      { id: "i2", name: "Two", state: "pending" },
      { id: "i3", name: "Three", state: "pending" },
    ]);
    expect(render()).toContain('aria-label="Loading"');
  });

  it("every instance failed: the card shows the problem", () => {
    fillCache([
      { id: "local", name: "Controller", state: "online", error: "analytics_query_timeout" },
      { id: "i1", name: "One", state: "online", error: "analytics_query_timeout" },
      { id: "i2", name: "Two", state: "offline", error: "instance_offline" },
      { id: "i3", name: "Three", state: "online", error: "analytics_query_timeout" },
    ]);
    const html = render();
    expect(html).toContain('role="alert"');
  });
});
