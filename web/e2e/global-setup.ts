import { spawnSync } from "node:child_process";

// Reads the one-time setup code from the log of the e2e container (`make e2e-up`, or NPME_E2E_CONTAINER such as
// npme-e2e-apps for `make e2e-apps`) for the claim test.
export default function globalSetup() {
  const container = process.env.NPME_E2E_CONTAINER || "npme-e2e";
  const logs = spawnSync("docker", ["logs", container], { encoding: "utf8" });
  if (logs.status !== 0) throw new Error(`docker logs ${container} failed: ${logs.stderr || logs.error}`);
  const m = /"code":"([0-9A-Z-]+)"/.exec(logs.stdout + logs.stderr);
  if (!m) throw new Error(`no setup code in the log of ${container} (is the instance already claimed? start a fresh container)`);
  process.env.NPME_E2E_CODE = m[1];
}
