import { afterEach, describe, expect, test, vi } from "vitest";
import { apiMiddleware, fleetForwardedHeader, setUnauthorizedHandler } from "./client";

async function respond(response: Response, schemaPath = "/api/v1/hosts") {
  const onResponse = apiMiddleware.onResponse as (p: { response: Response; schemaPath: string }) => Promise<Response | undefined> | Response | undefined;
  return onResponse({ response, schemaPath });
}

describe("401 handling of the API clients", () => {
  afterEach(() => setUnauthorizedHandler(() => {}));

  test("a 401 of this instance ends the session", async () => {
    const logout = vi.fn();
    setUnauthorizedHandler(logout);
    expect(await respond(new Response("{}", { status: 401 }))).toBeUndefined();
    expect(logout).toHaveBeenCalledTimes(1);
  });

  test("a 401 at the login does not", async () => {
    const logout = vi.fn();
    setUnauthorizedHandler(logout);
    await respond(new Response("{}", { status: 401 }), "/api/v1/auth/login");
    expect(logout).not.toHaveBeenCalled();
  });

  test("a 401 an instance sent through the fleet proxy becomes an instance error", async () => {
    const logout = vi.fn();
    setUnauthorizedHandler(logout);
    const out = await respond(
      new Response('{"code":"unauthenticated"}', { status: 401, headers: { [fleetForwardedHeader]: "1" } }),
      "/api/v1/hosts",
    );
    expect(logout).not.toHaveBeenCalled();
    expect(out?.status).toBe(401);
    expect(await out?.json()).toEqual({
      status: 401,
      code: "instance_refused",
      detail: "The instance refused the controller's access — check the Fleet page.",
      hint: "Open the Fleet page: reconnect the instance, or remove it and pair it again.",
    });
  });
});
