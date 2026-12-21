import { describe, expect, test } from "vitest";
import { ApiError } from "../../api/client";
import type { FleetShare } from "./api";
import { copyState, fleetIdOf, fleetOffers, fleetValue, offerOption, onlyUnknownCredential, shareAndUse, widenShare, type ShareDeps } from "./fleetPick";

type Status = NonNullable<FleetShare["status"]>[number];

function share(id: string, mode: FleetShare["mode"], status: Partial<Status> | null, extra: Partial<FleetShare> = {}): FleetShare {
  return {
    kind: "dns_credential",
    id,
    name: id.toUpperCase(),
    mode,
    instances: mode === "selected" ? ["other"] : [],
    shareable: true,
    status: status ? [{ instance_id: "inst", name: "Hetzner", status: "not_shared", used_by: [], ...status }] : [],
    ...extra,
  };
}

describe("fleetValue", () => {
  test("round trip, other values are no fleet values", () => {
    expect(fleetIdOf(fleetValue("abc"))).toBe("abc");
    expect(fleetIdOf("abc")).toBeNull();
    expect(fleetIdOf("")).toBeNull();
  });
});

describe("fleetOffers", () => {
  const items = [
    { id: "a", name: "Cloudflare" },
    { id: "b", name: "Already copied" },
    { id: "c", name: "Skipped" },
    { id: "d", name: "On the way" },
    { id: "e", name: "Bunny" },
  ];
  const shares = [
    share("a", "none", { status: "not_shared" }),
    share("b", "all", { status: "copied", copy_id: "x" }),
    share("c", "all", { status: "skipped", reason: "the name is used by a local object" }),
    share("d", "selected", { status: "pending" }, { instances: ["inst"] }),
    share("e", "selected", { status: "not_shared" }),
  ];
  const base = { kind: "dns_credential" as const, items, shares, instanceId: "inst", instanceName: "Hetzner", copies: [] };

  test("leaves out copied objects, marks values, sorts usable ones first by name", () => {
    const out = fleetOffers(base);
    expect(out.map((o) => o.originId)).toEqual(["e", "a", "d", "c"]);
    expect(out[0].item.id).toBe(fleetValue("e"));
    expect(out.find((o) => o.originId === "d")?.shared).toBe(true);
    expect(out.find((o) => o.originId === "c")?.reason).toBe("Hetzner could not take it: the name is used by a local object");
  });

  test("without the share right only already shared objects stay usable", () => {
    const out = fleetOffers({ ...base, denied: "no right" });
    expect(out.filter((o) => !o.reason).map((o) => o.originId)).toEqual(["d"]);
    expect(out.find((o) => o.originId === "a")?.reason).toBe("no right");
  });

  test("unshareable certificates are disabled", () => {
    const out = fleetOffers({
      ...base,
      kind: "certificate",
      items: [{ id: "h", name: "HTTP-01" }],
      shares: [share("h", "none", { status: "not_shared" }, { kind: "certificate", shareable: false })],
    });
    expect(out[0].reason).toMatch(/Only DNS-01/);
  });

  test("without the share list: names of copies are left out, the rest disabled", () => {
    const out = fleetOffers({
      ...base,
      shares: undefined,
      denied: "no right",
      copies: [
        { name: "Cloudflare", fleet_managed: true },
        { name: "Bunny" }, // a local object of the same name is no copy
      ],
    });
    expect(out.map((o) => [o.originId, o.reason])).toEqual([
      ["b", "no right"],
      ["e", "no right"],
      ["d", "no right"],
      ["c", "no right"],
    ]);
  });

  test("option under the group", () => {
    const [o] = fleetOffers({ ...base, items: [items[3]] });
    expect(offerOption(o, "From ctl", (x) => x.name)).toEqual({
      value: fleetValue("d"),
      label: "On the way",
      group: "From ctl",
      disabled: false,
      description: "On the way · already shared, its copy is on the way",
    });
  });
});

describe("widenShare", () => {
  test("adds the instance", () => {
    expect(widenShare({ mode: "none", instances: [] }, "inst")).toEqual({ mode: "selected", instances: ["inst"] });
    expect(widenShare({ mode: "selected", instances: ["x"] }, "inst")).toEqual({ mode: "selected", instances: ["x", "inst"] });
    expect(widenShare({ mode: "selected", instances: ["inst"] }, "inst")).toBeNull();
    expect(widenShare({ mode: "all", instances: null }, "inst")).toBeNull();
  });
});

describe("copyState", () => {
  test("done needs the copy ID", () => {
    expect(copyState(share("a", "all", { status: "copied", copy_id: "x" }), "inst", "H")).toEqual({ state: "done", id: "x" });
    expect(copyState(share("a", "all", { status: "copied" }), "inst", "H")).toEqual({ state: "wait" });
    expect(copyState(share("a", "all", { status: "pending" }), "inst", "H")).toEqual({ state: "wait" });
    expect(copyState(share("a", "all", { status: "offline" }), "inst", "H").state).toBe("failed");
  });
});

describe("onlyUnknownCredential", () => {
  test("only the credential field", () => {
    const p = { status: 422, code: "invalid_input", errors: [{ message: "unknown DNS credential", location: "body.dns_credential_id" }] };
    expect(onlyUnknownCredential(p)).toBe(true);
    expect(onlyUnknownCredential({ ...p, errors: [...p.errors, { message: "x", location: "body.name" }] })).toBe(false);
    expect(onlyUnknownCredential({ status: 409, code: "name_taken" })).toBe(false);
  });
});

describe("shareAndUse", () => {
  /** Fake controller: answers in order; the clock moves one second per sleep. */
  function fake(answers: FleetShare[]) {
    let t = 0;
    const puts: unknown[] = [];
    const deps: ShareDeps = {
      // the last answer repeats
      getShare: async () => (answers.length > 1 ? answers.shift()! : answers[0]),
      putShare: async (_k, _id, body) => {
        puts.push(body);
        return answers.length > 1 ? answers.shift()! : answers[0];
      },
      sleep: async (ms) => {
        t += ms;
      },
      now: () => t,
    };
    return { deps, puts, time: () => t };
  }

  test("shares, waits for the copy and returns its ID", async () => {
    const f = fake([
      share("a", "none", { status: "not_shared" }),
      share("a", "selected", { status: "pending" }, { instances: ["inst"] }),
      share("a", "selected", { status: "pending" }, { instances: ["inst"] }),
      share("a", "selected", { status: "copied", copy_id: "copy-a" }, { instances: ["inst"] }),
    ]);
    const texts: string[] = [];
    await expect(shareAndUse("dns_credential", "a", { id: "inst", name: "Hetzner" }, f.deps, (t) => texts.push(t))).resolves.toBe("copy-a");
    expect(f.puts).toEqual([{ mode: "selected", instances: ["inst"] }]);
    expect(texts[0]).toBe('Sharing DNS credential "A" with Hetzner…');
  });

  test("an existing copy is used without a change", async () => {
    const f = fake([share("a", "all", { status: "copied", copy_id: "copy-a" })]);
    await expect(shareAndUse("dns_credential", "a", { id: "inst", name: "Hetzner" }, f.deps)).resolves.toBe("copy-a");
    expect(f.puts).toEqual([]);
  });

  test("gives up after 30 seconds", async () => {
    const f = fake([share("a", "all", { status: "pending" })]);
    const err = await shareAndUse("dns_credential", "a", { id: "inst", name: "Hetzner" }, f.deps).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).problem.code).toBe("fleet_share_timeout");
    expect(f.time()).toBe(30_000);
  });

  test("a skip that lasts fails with the reason", async () => {
    const f = fake([share("a", "all", { status: "skipped", reason: "name used" })]);
    const err = await shareAndUse("dns_credential", "a", { id: "inst", name: "Hetzner" }, f.deps).catch((e: unknown) => e);
    expect((err as ApiError).problem.code).toBe("fleet_share_failed");
    expect((err as ApiError).problem.detail).toContain("name used");
    expect(f.time()).toBe(5_000);
  });
});
