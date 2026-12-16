import { spawnSync } from "node:child_process";

// Reads the one-time setup code from the log of the e2e container (`make e2e-up`) for the claim test.
export default function globalSetup() {
  const logs = spawnSync("docker", ["logs", "npme-e2e"], { encoding: "utf8" });
  if (logs.status !== 0) throw new Error(`docker logs npme-e2e failed: ${logs.stderr || logs.error}`);
  const m = /"code":"([0-9A-Z-]+)"/.exec(logs.stdout + logs.stderr);
  if (!m) throw new Error("no setup code in the log of npme-e2e (is the instance already claimed? run make e2e-down e2e-up)");
  process.env.NPME_E2E_CODE = m[1];
}
