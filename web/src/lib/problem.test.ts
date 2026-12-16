import { describe, expect, it } from "vitest";
import { fieldErrors } from "./problem";

describe("fieldErrors", () => {
  it("maps schema error locations", () => {
    const p = {
      status: 422,
      code: "validation_failed",
      errors: [
        { message: "expected length >= 1", location: "body.proxy.locations[0].path" },
        { message: "required", location: "body.name" },
      ],
    };
    expect(fieldErrors(p)).toEqual({ "proxy.locations.0.path": "expected length >= 1", name: "required" });
  });
  it("maps the field of an invalid_input detail", () => {
    const p = { status: 422, code: "invalid_input", detail: "proxy.locations[1].path: must start with /" };
    expect(fieldErrors(p)).toEqual({ "proxy.locations.1.path": "must start with /" });
  });
  it("returns {} for other problems", () => {
    expect(fieldErrors({ status: 409, code: "domain_taken", detail: "example.com is used by another host" })).toEqual({});
  });
});
