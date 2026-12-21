import { describe, expect, it } from "vitest";
import { DEFAULT_STATE, parseState, toSearch, type AnalyticsState } from "../state";
import { alertErrors, DEFAULT_ALERT, segmentHost, segmentSelection, segmentToState, stateToSegment, type Segment } from "./model";

const seg = (over: Partial<Segment>): Segment => ({
  id: "s1",
  name: "Retro plugin",
  filters: [],
  host: "",
  bots: "include",
  traffic: "",
  range: "7d",
  compare: false,
  pinned: false,
  fleet: false,
  created_at: 0,
  updated_at: 0,
  updated_by: "admin",
  ...over,
});

describe("saved filter and analytics URL state", () => {
  it("a state survives the way through a saved filter and the URL", () => {
    const state: AnalyticsState = {
      ...DEFAULT_STATE,
      range: "30d",
      compare: true,
      bots: "exclude",
      filters: { host: "0190a1b2-0000-7000-8000-000000000001" },
      conds: [
        { field: "domain", op: "is", values: ["example.com"] },
        { field: "path", op: "prefix", values: ["/a,b", "/c\\d"] },
        { field: "status", op: "between", values: ["400", "599"] },
      ],
      traffic: "remote",
    };
    for (const fleet of [false, true]) {
      const fields = stateToSegment(state, fleet);
      expect(fields.hostError).toBeUndefined();
      const back = segmentToState(seg({ ...fields, fleet, filters: fields.filters ?? [], host: fields.host ?? "", bots: fields.bots ?? "", traffic: fields.traffic ?? "", range: fields.range ?? "", compare: !!fields.compare }));
      expect(back).toEqual(state);
      expect(parseState(toSearch(back))).toEqual(state);
    }
  });

  it("a fleet saved filter keeps the instance of its host", () => {
    const state = segmentToState(seg({ fleet: true, host: "inst-b:h1", filters: ["country:is:DE"] }));
    expect(state.filters.host).toBe("inst-b:h1");
    expect(stateToSegment(state, true).host).toBe("inst-b:h1");
    expect(segmentToState(seg({ fleet: true, host: "local:h2" })).filters.host).toBe("h2");
  });

  it("a host of another instance needs a fleet saved filter", () => {
    expect(segmentHost("inst-b:h1", false).error).toBeTruthy();
    expect(segmentHost("local:h1", false)).toEqual({ host: "h1" });
    expect(segmentHost("_", false)).toEqual({ host: "_" });
    expect(segmentHost("h1", true)).toEqual({ host: "local:h1" });
  });

  it("ranges the saved filter cannot keep become 7 days; bad stored values fall back", () => {
    expect(stateToSegment({ ...DEFAULT_STATE, range: "1h" }, false).range).toBe("7d");
    expect(stateToSegment({ ...DEFAULT_STATE, range: "custom", from: 1, to: 2 }, false).range).toBe("7d");
    const s = segmentToState(seg({ range: "1y", bots: "x", traffic: "y", filters: ["bad", "country:is:DE"] }));
    expect(s.range).toBe("7d");
    expect(s.bots).toBe("include");
    expect(s.traffic).toBe("");
    expect(s.conds).toEqual([{ field: "country", op: "is", values: ["DE"] }]);
  });
});

describe("alert fields", () => {
  it("the default alert is valid", () => {
    expect(alertErrors(DEFAULT_ALERT)).toEqual({});
  });

  it("a share is a percent and needs a minimum of requests", () => {
    expect(alertErrors({ ...DEFAULT_ALERT, threshold: 101 }).threshold).toBeTruthy();
    expect(alertErrors({ ...DEFAULT_ALERT, threshold: -1 }).threshold).toBeTruthy();
    expect(alertErrors({ ...DEFAULT_ALERT, threshold: 12.5 })).toEqual({});
    expect(alertErrors({ ...DEFAULT_ALERT, min_requests: 0 }).min_requests).toBeTruthy();
    expect(alertErrors({ ...DEFAULT_ALERT, min_requests: 1_000_001 }).min_requests).toBeTruthy();
  });

  it("requests are a whole number without a minimum of requests", () => {
    const a = { ...DEFAULT_ALERT, metric: "requests", threshold: 5000, min_requests: undefined };
    expect(alertErrors(a)).toEqual({});
    expect(alertErrors({ ...a, threshold: 1.5 }).threshold).toBeTruthy();
    expect(alertErrors({ ...a, threshold: NaN }).threshold).toBeTruthy();
  });

  it("window, metric and direction stay in their ranges", () => {
    expect(alertErrors({ ...DEFAULT_ALERT, window_minutes: 14 }).window_minutes).toBeTruthy();
    expect(alertErrors({ ...DEFAULT_ALERT, window_minutes: 1441 }).window_minutes).toBeTruthy();
    expect(alertErrors({ ...DEFAULT_ALERT, window_minutes: 1440 })).toEqual({});
    expect(alertErrors({ ...DEFAULT_ALERT, metric: "share_3xx" }).metric).toBeTruthy();
    expect(alertErrors({ ...DEFAULT_ALERT, op: "equal" }).op).toBeTruthy();
  });
});

describe("saved filters of another fleet instance", () => {
  it("keep their host on that instance and open there", () => {
    const remote = { ...seg({ host: "h1" }), _instance: "inst-b" };
    expect(segmentToState(remote).filters.host).toBe("inst-b:h1");
    expect(segmentHost("inst-b:h1", false, "inst-b")).toEqual({ host: "h1" });
    expect(segmentHost("h1", false, "inst-b").error).toBeTruthy();
    expect(segmentSelection(remote, true)).toBe("inst-b");
    expect(segmentSelection(seg({}), true)).toBe("local");
    expect(segmentSelection(seg({ fleet: true }), true)).toBeUndefined();
  });
});
