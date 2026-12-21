import { describe, expect, it } from "vitest";
import { blockOrigin, explainedBlock } from "./BlockState";
import { evidenceHref, evidenceOrder, evidenceRange } from "./BlockEvidence";
import type { ProfileBlock } from "./merge";

const at = Date.UTC(2026, 11, 21, 10, 0);

function block(p: Partial<ProfileBlock>): ProfileBlock {
  return { id: "b", kind: "scanner", target: "203.0.113.9", reason: "rule:attack_paths", created_at: at, expires_at: 0, released_at: 0, released_by: "", active: true, returns: null, instance: null, instanceName: "home", ...p };
}

describe("evidence", () => {
  it("ends the window just after the block start and filters out refused requests", () => {
    expect(evidenceRange(at, 10)).toEqual({ from: at - 600_000, to: at + 2000 });
    const href = evidenceHref("203.0.113.9", at, "abc", 10);
    expect(href).toContain("range=custom");
    expect(href).toContain(`from=${at - 600_000}`);
    expect(href).toContain("blocked%3Ais%3Anone");
    expect(href).toContain("instance=abc");
    expect(evidenceHref("203.0.113.9", at, undefined)).not.toContain("instance=");
  });

  it("puts rule hits first, then the newest", () => {
    const rows = [
      { ts: 3, rule: "" },
      { ts: 1, rule: "attack_paths" },
      { ts: 2, rule: "none" },
      { ts: 4, rule: "no_user_agent" },
    ];
    expect(evidenceOrder(rows).map((r) => r.ts)).toEqual([4, 1, 3, 2]);
  });
});

describe("blockOrigin", () => {
  it("finds the instance that reported a fleet block, else All", () => {
    const own = block({ id: "own", instance: "a", instanceName: "web" });
    const copy = block({ id: "copy", kind: "fleet", reason: "fleet:attack_paths", created_at: at + 30_000, instance: null });
    expect(blockOrigin([copy, own], copy)).toBe("a");
    expect(blockOrigin([copy], copy)).toBeUndefined();
    expect(blockOrigin([own], own)).toBe("a");
  });

  it("explains the newest active block of the address itself", () => {
    const old = block({ id: "old", active: false, created_at: at - 1000 });
    const range = block({ id: "range", target: "203.0.113.0/24", created_at: at + 5000 });
    const now = block({ id: "now", created_at: at });
    expect(explainedBlock([range, now, old], "203.0.113.9")?.id).toBe("now");
    expect(explainedBlock([range], "203.0.113.9")?.id).toBe("range");
  });
});
