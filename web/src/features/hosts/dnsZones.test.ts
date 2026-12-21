import { describe, expect, it } from "vitest";
import { boxState, fleetCheck, fleetZones, hostProxied, hostProxyState, noZoneReasons, placeDomains, zoneRefs, type FleetZonesPart, type ZonesAnswer } from "./dnsZones";

const zone = (name: string, cred = "c1", credName = "Cloudflare main") => ({ id: `z-${name}`, name, credential_id: cred, credential_name: credName });
const answer = (zones: string[], creds: { name: string; error?: string }[] = [{ name: "Cloudflare main" }]): ZonesAnswer => ({
  zones: zones.map((z) => zone(z)),
  credentials: creds.map((c, i) => ({ id: `c${i + 1}`, provider: "cloudflare", ...c })),
});
const part = (inst: string | null, name: string, a: ZonesAnswer): FleetZonesPart => ({ ...a, _instance: inst, _instanceName: name });

const base = { allowed: true, ctrl: [], other: [], instName: "edge" };

describe("boxState", () => {
  it("takes the host instance's zones from its own answer, not from the fleet list (form under All or /i/<id>)", () => {
    // The fleet list is still pending for the host's instance "edge" (only the controller answered): the zones of
    // "edge" must still make the domain manageable. Before, they were picked out of the fleet list and the box was empty.
    const fleet = [part(null, "ctrl", answer([]))];
    const { ctrl, other } = fleetZones(fleet, "edge");
    const s = boxState({ ...base, names: ["shop.example.com"], own: { error: null, data: answer(["example.com"]) }, ctrl, other });
    expect(s.kind).toBe("ready");
    expect(s.kind === "ready" && s.places).toEqual([{ domain: "shop.example.com", kind: "own", zone: zoneRefs(answer(["example.com"]), "edge")[0] }]);
  });

  it("says loading or the error instead of showing nothing", () => {
    expect(boxState({ ...base, names: ["shop.example.com"], own: { error: null, data: undefined } })).toEqual({ kind: "loading" });
    expect(boxState({ ...base, names: ["shop.example.com"], own: { error: "Instance offline", data: undefined } })).toEqual({
      kind: "error",
      detail: "Instance offline",
    });
  });

  it("shows the box before a domain is typed when the instance or the controller manages DNS", () => {
    expect(boxState({ ...base, names: [], own: { error: null, data: answer(["example.com"]) } }).kind).toBe("ready");
    const ctrl = zoneRefs(answer(["example.org"]), "ctrl");
    expect(boxState({ ...base, names: [], own: { error: null, data: answer([], []) }, ctrl }).kind).toBe("ready");
    expect(boxState({ ...base, names: [], own: { error: null, data: answer([], []) } }).kind).toBe("no_credential");
  });

  it("is hidden only without the right to read zones", () => {
    expect(boxState({ ...base, allowed: false, names: ["a.example.com"], own: { error: null, data: answer(["example.com"]) } })).toEqual({ kind: "hidden" });
  });
});

describe("fleetZones and placeDomains", () => {
  it("splits the fleet list into the controller's and other instances' zones, without the host's own instance", () => {
    const fleet = [part(null, "ctrl", answer(["example.org"])), part("edge", "edge", answer(["example.com"])), part("lab", "lab", answer(["example.net"]))];
    const { ctrl, other } = fleetZones(fleet, "edge");
    expect(ctrl.map((z) => z.name)).toEqual(["example.org"]);
    expect(other.map((z) => z.name)).toEqual(["example.net"]);
    // on the controller itself there is no "shared from the controller"
    expect(fleetZones(fleet, null).ctrl).toEqual([]);
    expect(fleetZones(fleet, null).other.map((z) => z.name)).toEqual(["example.com", "example.net"]);

    const own = zoneRefs(answer(["example.com"]), "edge");
    const kinds = placeDomains(["a.example.com", "b.example.org", "c.example.net", "d.example.info"], own, ctrl, other).map((p) => p.kind);
    expect(kinds).toEqual(["own", "ctrl", "other", "none"]);
  });

  it("matches wildcard domains and sub-zones", () => {
    const own = zoneRefs(answer(["example.com", "dev.example.com"]), "edge");
    const [w, s] = placeDomains(["*.example.com", "api.dev.example.com"], own, [], []);
    expect(w.kind === "own" && w.zone.name).toBe("example.com");
    expect(s.kind === "own" && s.zone.name).toBe("dev.example.com");
  });
});

describe("noZoneReasons", () => {
  it("names the zone and the credential's account", () => {
    expect(noZoneReasons(["tools.example.net"], answer(["example.com"]), "edge", () => "example.net")).toEqual([
      'tools.example.net: the zone example.net is not in the Cloudflare account of "Cloudflare main" — npme cannot manage its records (or the Cloudflare proxy).',
    ]);
    expect(noZoneReasons(["tools.example.net"], answer(["example.com"]), "edge", () => "")[0]).toContain('no zone in the Cloudflare account of "Cloudflare main" holds it');
  });

  it("gives one line when the reason is the same for every domain", () => {
    expect(noZoneReasons(["a.example.net", "b.example.net"], answer([], []), "edge", () => "example.net")).toEqual([
      "npme cannot manage the records (or the Cloudflare proxy) of a.example.net, b.example.net: edge uses no Cloudflare credential for DNS management. Switch one on on the DNS page.",
    ]);
    expect(noZoneReasons(["a.example.net"], answer([], [{ name: "Cloudflare main", error: "token rejected" }]), "edge", () => "")).toEqual([
      'a.example.net: npme cannot manage its records (or the Cloudflare proxy): the zones of "Cloudflare main" could not be read (token rejected).',
    ]);
    expect(noZoneReasons([], answer([]), "edge", () => "")).toEqual([]);
  });
});

describe("hostProxied", () => {
  it("follows the user's choice, else on only when every record is proxied", () => {
    expect(hostProxied(false, [true, true])).toBe(false);
    expect(hostProxied(true, [])).toBe(true);
    expect(hostProxied(undefined, [true, true])).toBe(true);
    expect(hostProxied(undefined, [true, false])).toBe(false);
    expect(hostProxied(undefined, [true, undefined])).toBe(false);
    expect(hostProxied(undefined, [])).toBe(false);
  });
});

describe("hostProxyState", () => {
  it("waits for the plan instead of showing off and flipping", () => {
    expect(hostProxyState(undefined, [], false)).toEqual({ checked: false, pending: true, mixed: false });
    expect(hostProxyState(undefined, [true, true], true)).toEqual({ checked: true, pending: false, mixed: false });
  });
  it("shows mixed records as off with the mixed flag", () => {
    expect(hostProxyState(undefined, [true, false], true)).toEqual({ checked: false, pending: false, mixed: true });
    expect(hostProxyState(undefined, [false, false], true)).toEqual({ checked: false, pending: false, mixed: false });
  });
  it("follows the user's choice at once, also before the plan is loaded", () => {
    expect(hostProxyState(true, [false], false)).toEqual({ checked: true, pending: false, mixed: false });
  });
});

describe("fleetCheck and noZoneReasons without the other instances' zones", () => {
  const entry = (ref: string | null, name: string, state = "online", error?: string) => ({ ref, name, state, error });
  const ok = { isController: true, pending: false, error: null, instances: [entry(null, "ctrl"), entry("edge", "edge")], inst: "edge" };

  it("is ok without a fleet or when every other instance answered", () => {
    expect(fleetCheck({ ...ok, isController: false, pending: true, answered: new Set() })).toEqual({ state: "ok" });
    expect(fleetCheck({ ...ok, answered: new Set([null]) })).toEqual({ state: "ok" });
  });

  it("is pending or failed while the controller's zones are not known", () => {
    expect(fleetCheck({ ...ok, pending: true, answered: new Set() })).toEqual({ state: "pending", who: "the controller's zones" });
    expect(fleetCheck({ ...ok, error: "Bad gateway", answered: new Set() })).toEqual({ state: "failed", who: "the controller's zones", error: "Bad gateway" });
    expect(fleetCheck({ ...ok, instances: [entry(null, "ctrl", "online", "timeout"), entry("edge", "edge")], answered: new Set(["edge"]) })).toEqual({
      state: "failed",
      who: "the controller's zones",
      error: "ctrl: timeout",
    });
    expect(fleetCheck({ ...ok, instances: [entry(null, "ctrl", "pending")], answered: new Set() })).toEqual({ state: "pending", who: "the controller's zones" });
    expect(fleetCheck({ ...ok, inst: null, instances: [entry(null, "ctrl"), entry("lab", "lab", "offline")], answered: new Set([null]) })).toEqual({
      state: "failed",
      who: "the zones of lab",
      error: "lab: offline",
    });
  });

  it("never says 'not in the account' while those zones are not known", () => {
    const failed = { state: "failed" as const, who: "the controller's zones", error: "timeout" };
    const [line] = noZoneReasons(["tools.example.net"], answer(["example.com"]), "edge", () => "example.net", failed);
    expect(line).toBe('tools.example.net: not in the zones of "Cloudflare main" — the controller\'s zones could not be checked (timeout).');
    expect(line).not.toContain("not in the Cloudflare account");
    const [wait] = noZoneReasons(["tools.example.net"], answer(["example.com"]), "edge", () => "", { state: "pending", who: "the controller's zones" });
    expect(wait).toBe('tools.example.net: not in the zones of "Cloudflare main" — the controller\'s zones could not be checked (still loading).');
  });
});
