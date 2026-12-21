import { afterEach, expect, test } from "vitest";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import { listPath } from "./instance";

afterEach(() => queryClient.removeQueries({ queryKey: qk.fleetInstances }));

test("listPath without a fleet keeps the path for this instance", () => {
  expect(listPath(null, "/hosts")).toBe("/hosts");
  expect(listPath(undefined, "/hosts")).toBe("/hosts");
  expect(listPath("b", "/settings#crowdsec")).toBe("/settings?on=b#crowdsec");
});

test("on a controller a link names its instance as the hint ?on=, never the selection", () => {
  queryClient.setQueryData(qk.fleetInstances, { role: "controller", local: { id: "local", name: "c" }, instances: [{ id: "b" }] });
  expect(listPath(null, "/hosts?q=x")).toBe("/hosts?q=x&on=local");
  expect(listPath(undefined, "/hosts")).toBe("/hosts");
  expect(listPath("b", "/hosts")).toBe("/hosts?on=b");
  expect(listPath("b", "/hosts")).not.toContain("instance=");
});
