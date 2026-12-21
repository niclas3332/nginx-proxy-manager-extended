import { describe, expect, it } from "vitest";
import { byName, responseBody, responseText, responseValues, statusError } from "./responses";

describe("block responses", () => {
  it("maps form values to the REST body and back", () => {
    expect(responseBody(responseValues(undefined, false, true))).toBeUndefined();
    expect(responseValues(undefined, false, false).kind).toBe("close");
    expect(responseValues(undefined, true, false)).toEqual({ kind: "status", status: "429", body: "page", site_id: "" });
    expect(responseBody({ kind: "site", status: "451", body: "page", site_id: "s1" })).toEqual({ kind: "site", status: 451, site_id: "s1" });
    expect(responseBody({ kind: "status", status: "403", body: "empty", site_id: "" })).toEqual({ kind: "status", status: 403, body: "empty" });
  });

  it("checks the status", () => {
    const v = (status: string) => ({ kind: "status" as const, status, body: "page" as const, site_id: "" });
    expect(statusError(v("403"), false)).toBeUndefined();
    expect(statusError(v("444"), false)).toBeDefined();
    expect(statusError(v("302"), false)).toBeDefined();
    expect(statusError(v("503"), true)).toBeUndefined();
    expect(statusError(v("403"), true)).toBeDefined();
  });

  it("describes an answer and names sites by name", () => {
    expect(responseText({ kind: "close" })).toBe("Close the connection (444)");
    expect(responseText({ kind: "site", status: 451, site_id: "s1", site_name: "sorry" })).toBe("site sorry with 451");
    expect(byName({ kind: "site", status: 403, site_id: "s1", site_name: "sorry" })).toEqual({ kind: "site", status: 403, site_name: "sorry" });
  });
});
