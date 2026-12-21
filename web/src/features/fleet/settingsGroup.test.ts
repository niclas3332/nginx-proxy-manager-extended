import { expect, test } from "vitest";
import { groupByFleet } from "./fleetGroup";

// The settings overview groups each setting's value text over the instances (FleetSettings Overview).
test("a setting's value on every instance is one entry with all, differing values one entry each", () => {
  const items = [
    { days: 7, _instance: null, _instanceName: "ctl" },
    { days: 7, _instance: "a", _instanceName: "alpha" },
    { days: 14, _instance: "b", _instanceName: "beta" },
  ];
  const of = items.map((x) => ({ ref: x._instance, name: x._instanceName }));
  const same = groupByFleet(items.slice(0, 2), (x) => `${x.days} days`, of.slice(0, 2));
  expect(same.map((e) => [e.key, e.all])).toEqual([["7 days", true]]);
  const differ = groupByFleet(items, (x) => `${x.days} days`, of);
  expect(differ.map((e) => [e.key, e.instances.map((i) => i.name), e.all])).toEqual([
    ["7 days", ["ctl", "alpha"], false],
    ["14 days", ["beta"], false],
  ]);
});
