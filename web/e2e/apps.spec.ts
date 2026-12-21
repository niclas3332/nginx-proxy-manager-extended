import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { tarBytes } from "../src/features/sites/tar";

// Apps end-to-end (`make e2e-apps`): a fresh container with NPME_APPS=on and the apps flags (root start, SETUID,
// SETGID, KILL, CHOWN). Downloads Node.js from nodejs.org and PHP from static-php.dev, deploys a Node app (with a
// build, a secret and a zero-downtime switch) and a PHP app, and checks them through nginx and the UI. Then git
// builds from gitserve (make gitserve-up, reached as host.docker.internal): a site build, a hostile build and an app
// build with one preview. Never runs with the smoke tests (both claim the instance).

test.skip(!process.env.NPME_E2E_APPS, "set NPME_E2E_APPS=1 (make e2e-apps)");

const USER = "admin";
const PASSWORD = "e2e-Password-123";
const HTTP_PORT = 18180;
const PHP_VERSION = "8.4.23";
const NODE_HOST = "node.e2e.test";
const PHP_HOST = "php.e2e.test";
const SECRET = "e2e-not-a-real-secret";
const headers = { "X-NPME-Request": "1" };
const CONTAINER = process.env.NPME_E2E_CONTAINER || "npme-e2e-apps";
const GIT_URL = "http://host.docker.internal:18190";
const GITSERVE = "http://127.0.0.1:18190";

async function login(page: Page) {
  await page.goto("/login");
  await page.getByRole("textbox", { name: "Username", exact: true }).fill(USER);
  await page.getByRole("textbox", { name: "Password", exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Log in", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
}

/** One request to nginx's HTTP port with the Host header host. */
function request(p: string, host: string): Promise<{ status: number; body: string; type: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: HTTP_PORT, path: p, headers: { Host: host }, agent: false }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8"), type: String(res.headers["content-type"] ?? "") }),
      );
    });
    req.on("error", reject);
    req.end();
  });
}

/** A tar.gz of files (path → text). */
function archive(files: Record<string, string>): Buffer {
  const text = new TextEncoder();
  const entries = Object.entries(files).map(([p, data]) => ({ path: p, data: text.encode(data) }));
  return gzipSync(tarBytes(entries, Math.floor(Date.now() / 1000)));
}

/**
 * The Node app of version label: the build writes dist/answer.txt, the server answers it on / and prints "listening";
 * /secret tells whether E2E_SECRET arrived, /log prints a line.
 */
function nodeApp(label: string): Record<string, string> {
  return {
    "package.json": JSON.stringify({ name: "e2e-node", version: "1.0.0", private: true }),
    "build.js": `const fs = require("fs");\nfs.mkdirSync("dist", { recursive: true });\nfs.writeFileSync("dist/answer.txt", "${label}");\nconsole.log("built ${label}");\n`,
    "server.js": [
      `const http = require("http");`,
      `const answer = require("fs").readFileSync("dist/answer.txt", "utf8");`,
      `http`,
      `  .createServer((req, res) => {`,
      `    if (req.url === "/healthz") return res.end("ok");`,
      `    if (req.url === "/log") {`,
      `      console.log("line from e2e");`,
      `      return res.end("logged");`,
      `    }`,
      `    if (req.url === "/secret") return res.end(process.env.E2E_SECRET === ${JSON.stringify(SECRET)} ? "secret ok" : "secret missing");`,
      `    res.end(answer);`,
      `  })`,
      `  .listen(Number(process.env.PORT), process.env.HOST, () => console.log("listening"));`,
      ``,
    ].join("\n"),
  };
}

async function getApp(api: APIRequestContext, ref: string) {
  const res = await api.get(`/api/v1/apps/${ref}`);
  expect(res.status()).toBe(200);
  return (await res.json()).app;
}

/** Waits until the app runs the live version number with a finished deploy. */
async function waitRunning(api: APIRequestContext, ref: string, number: number) {
  await expect
    .poll(
      async () => {
        const a = await getApp(api, ref);
        if (a.deploy?.stage === "failed") throw new Error(`deploy of ${ref} failed: ${a.deploy.error}`);
        return `${a.state} #${a.active_version?.number ?? 0} ${a.deploy?.stage ?? ""}`;
      },
      { timeout: 120_000, intervals: [1_000] },
    )
    .toBe(`running #${number} done`);
}

async function installRuntime(api: APIRequestContext, kind: string, version: string) {
  const res = await api.post("/api/v1/runtimes", { headers, data: { kind, version } });
  expect(res.status(), await res.text()).toBe(202);
  await expect
    .poll(
      async () => {
        const { installed } = await (await api.get("/api/v1/runtimes")).json();
        const r = (installed ?? []).find((x: { kind: string; version: string }) => x.kind === kind && x.version === version);
        if (r?.status === "failed") throw new Error(`install of ${kind} ${version} failed: ${r.error}`);
        return r?.status;
      },
      { timeout: 240_000, intervals: [2_000] },
    )
    .toBe("installed");
}

/** Runs a shell command in the container (as root without capabilities, or as user) and returns its standard output. */
function inContainer(cmd: string, user = "0"): string {
  return spawnSync("docker", ["exec", "--user", user, CONTAINER, "sh", "-c", cmd], { encoding: "utf8" }).stdout;
}

/** The uids of all processes in the container (the image has no ps). */
function processUIDs(): number[] {
  return inContainer("stat -c %u /proc/[0-9]* 2>/dev/null")
    .split(/\s+/)
    .filter(Boolean)
    .map(Number);
}

/** A new commit of the gitserve repository repo on branch (default main); returns its SHA. */
async function pushCommit(repo: string, branch = "main"): Promise<string> {
  const res = await fetch(`${GITSERVE}/_fixture/${repo}/commit?branch=${encodeURIComponent(branch)}`, { method: "POST" });
  const text = await res.text();
  expect(res.status, text).toBe(200);
  return (JSON.parse(text) as { sha: string }).sha;
}

/** Connects the site or app ref to the gitserve repository repo (no polling: builds are started by the test). */
async function connect(api: APIRequestContext, kind: "site" | "app", ref: string, repo: string): Promise<string> {
  const res = await api.post("/api/v1/git-sources", {
    headers,
    data: { target_kind: kind, target_id: ref, repo_url: `${GIT_URL}/${repo}.git`, auth: { kind: "none" }, branch: "main", poll_interval_seconds: 0 },
  });
  expect(res.status(), await res.text()).toBe(201);
  return (await res.json()).source.id;
}

type Build = { id: string; status: string; stage: string; error: string; commit: { sha: string } };

/** Waits until the build has finished and returns it; a failed build fails the test with its log attached. */
async function waitBuild(api: APIRequestContext, id: string, timeout = 300_000): Promise<Build> {
  let b: Build | undefined;
  await expect
    .poll(
      async () => {
        b = (await (await api.get(`/api/v1/builds/${id}`)).json()).build;
        return b?.status;
      },
      { timeout, intervals: [1_000] },
    )
    .toMatch(/^(succeeded|failed|cancelled|superseded)$/);
  if (b!.status !== "succeeded") {
    const { log } = await (await api.get(`/api/v1/builds/${id}/log`)).json();
    await test.info().attach(`build-${id}.log`, { body: log ?? "", contentType: "text/plain" });
    throw new Error(`build ${id} ${b!.status} at ${b!.stage}: ${b!.error}`);
  }
  return b!;
}

/** Builds the head of the production branch of source id now and waits for it. */
async function buildNow(api: APIRequestContext, id: string): Promise<Build> {
  const res = await api.post(`/api/v1/git-sources/${id}/builds`, { headers, data: {} });
  expect(res.status(), await res.text()).toBe(202);
  return waitBuild(api, (await res.json()).build.id);
}

/** Creates a host and returns its ID. */
async function createHost(api: APIRequestContext, data: object): Promise<string> {
  const res = await api.post("/api/v1/hosts", { headers, data: { network: { mode: "everyone" }, ...data } });
  expect(res.status(), await res.text()).toBe(201);
  return (await res.json()).host.id;
}

/** Deletes hosts, then the git source, then the site or app (each when set). */
async function cleanup(api: APIRequestContext, hostIds: string[], sourceId: string, target: string) {
  // In a finally block: a failed delete is logged, never thrown (it would hide the failure of the test).
  const del = async (path: string) => {
    try {
      const res = await api.delete(path, { headers });
      if (!res.ok()) console.warn(`cleanup DELETE ${path}: HTTP ${res.status()} ${await res.text()}`);
    } catch (e) {
      console.warn(e);
    }
  };
  for (const id of hostIds) await del(`/api/v1/hosts/${id}`);
  if (sourceId) await del(`/api/v1/git-sources/${sourceId}`);
  if (target) await del(`/api/v1/${target}`);
}

let nodeVersion = "";
let nodeHostId = "";
let phpHostId = "";

test.describe.serial("apps", () => {
  test("claim", async ({ page }) => {
    const code = process.env.NPME_E2E_CODE;
    expect(code, "setup code from global-setup").toBeTruthy();
    await page.goto("/");
    await expect(page).toHaveURL(/\/setup$/);
    await page.getByRole("textbox", { name: "Setup code", exact: true }).fill(code!);
    await page.getByRole("textbox", { name: "Username", exact: true }).fill(USER);
    await page.getByRole("textbox", { name: "Password", exact: true }).fill(PASSWORD);
    await page.getByRole("textbox", { name: "Repeat password", exact: true }).fill(PASSWORD);
    await page.getByRole("button", { name: "Create account and log in" }).click();
    await expect(page).toHaveURL(/\/wizard$/);
    await page.getByRole("button", { name: "Skip the wizard" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Skip the wizard" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
  });

  test("sandbox and runtimes", async ({ page }) => {
    test.setTimeout(600_000);
    await login(page);
    const api = page.request;

    const system = await (await api.get("/api/v1/system/apps")).json();
    await test.info().attach("system-apps.json", { body: JSON.stringify(system, null, 2), contentType: "application/json" });
    expect(system.available, system.reason).toBe(true);
    expect(system.run_as.uid).toBe(10001);
    const active = (id: string) => system.protections.find((p: { id: string }) => p.id === id)?.active;
    expect(active("separate_user")).toBe(true);
    expect(active("seccomp")).toBe(true);

    // The probe results in the UI.
    await page.goto("/apps/protections");
    const seccomp = page.getByRole("listitem").filter({ hasText: "Seccomp filter" });
    await expect(seccomp.getByText("Active", { exact: true })).toBeVisible();
    await expect(page.getByText("10001:10001")).toBeVisible();

    const { available } = await (await api.get("/api/v1/runtimes")).json();
    const lts = (available ?? []).find((r: { kind: string; lts: string }) => r.kind === "node" && r.lts !== "");
    expect(lts, "a Node.js LTS version from nodejs.org").toBeTruthy();
    nodeVersion = lts.version;
    await installRuntime(api, "node", nodeVersion);
    await installRuntime(api, "php", PHP_VERSION);
  });

  test("node app", async ({ page }) => {
    test.setTimeout(300_000);
    await login(page);
    const api = page.request;

    const created = await api.post("/api/v1/apps", {
      headers,
      data: {
        name: "e2e-node",
        runtime: { kind: "node", version: nodeVersion },
        config: { start_command: "node server.js", build_command: "node build.js", health_path: "/healthz" },
      },
    });
    expect(created.status(), await created.text()).toBe(201);
    const appId: string = (await created.json()).app.id;

    // Version 1 through the API: extracted, built, started.
    const v1 = await api.post("/api/v1/apps/e2e-node/versions", {
      headers: { ...headers, "Content-Type": "application/octet-stream" },
      data: archive(nodeApp("v1")),
    });
    expect(v1.status(), await v1.text()).toBe(201);
    await waitRunning(api, "e2e-node", 1);

    const host = await api.post("/api/v1/hosts", {
      headers,
      data: { kind: "app", name: "E2E node", domains: [NODE_HOST], network: { mode: "everyone" }, app: { app_id: appId } },
    });
    expect(host.status(), await host.text()).toBe(201);
    nodeHostId = (await host.json()).host.id;
    await expect.poll(async () => (await request("/", NODE_HOST)).body, { timeout: 10_000 }).toBe("v1");

    // A secret through the Environment tab: stored, never shown again.
    await page.goto(`/apps/${appId}/env`);
    await page.getByRole("button", { name: "Add variable" }).click();
    await page.getByPlaceholder("NAME").fill("E2E_SECRET");
    await page.getByRole("checkbox", { name: "Secret" }).click();
    await page.getByPlaceholder("value").fill(SECRET);
    await page.getByRole("button", { name: "Save environment" }).click();
    await expect(page.getByText("Environment saved", { exact: true })).toBeVisible();
    await page.reload();
    await expect(page.getByPlaceholder("Stored — leave empty to keep")).toHaveValue("");
    expect((await getApp(api, appId)).env).toEqual([{ name: "E2E_SECRET", value: "", secret: true }]);

    // Version 2 as an app folder through the Versions tab (packed in the browser), built and switched while requests
    // run every 100 ms: every answer is 200.
    const dir = test.info().outputPath("e2e-node");
    mkdirSync(dir, { recursive: true });
    for (const [name, data] of Object.entries(nodeApp("v2"))) writeFileSync(path.join(dir, name), data);
    const statuses: number[] = [];
    let seenV2 = false;
    let stop = false;
    const loop = (async () => {
      while (!stop) {
        const r = await request("/", NODE_HOST).catch(() => ({ status: 0, body: "" }));
        statuses.push(r.status);
        if (r.body === "v2") seenV2 = true;
        await new Promise((ok) => setTimeout(ok, 100));
      }
    })();
    try {
      await page.goto(`/apps/${appId}/versions`);
      await page.getByLabel("App folder").setInputFiles(dir);
      await waitRunning(api, "e2e-node", 2);
      await expect.poll(() => seenV2, { timeout: 10_000 }).toBe(true);
    } finally {
      stop = true;
      await loop;
    }
    expect(statuses.length).toBeGreaterThan(10);
    expect(statuses.filter((s) => s !== 200)).toEqual([]);
    const log = await (await api.get("/api/v1/apps/e2e-node/versions/2/build-log")).json();
    expect(log.log).toContain("built v2");
    // The new instance got the secret.
    expect((await request("/secret", NODE_HOST)).body).toBe("secret ok");

    // The Logs tab loads the newest lines, then shows new ones live (server-sent events).
    await page.goto(`/apps/${appId}/logs`);
    const appLog = page.getByRole("log", { name: "Log of e2e-node" });
    await expect(appLog).toContainText("listening");
    await expect(page.getByText("Live", { exact: true })).toBeVisible();
    expect((await request("/log", NODE_HOST)).body).toBe("logged");
    await expect(appLog).toContainText("line from e2e");

    // Samples are taken every 5 s; the tab refetches every 10 s.
    await page.goto(`/apps/${appId}/resources`);
    await expect(page.getByRole("group", { name: "Memory, 1 h" }).locator("svg.recharts-surface")).toBeVisible({ timeout: 30_000 });

    expect((await api.post("/api/v1/apps/e2e-node/stop", { headers })).status()).toBe(202);
    await expect.poll(async () => (await request("/", NODE_HOST)).status, { timeout: 15_000, intervals: [500] }).toBe(503);
  });

  test("php app", async ({ page }) => {
    test.setTimeout(180_000);
    await login(page);
    const api = page.request;

    const created = await api.post("/api/v1/apps", { headers, data: { name: "e2e-php", runtime: { kind: "php", version: PHP_VERSION } } });
    expect(created.status(), await created.text()).toBe(201);
    const appId: string = (await created.json()).app.id;
    expect((await created.json()).app.config.php.document_root).toBe("public");

    const v1 = await api.post("/api/v1/apps/e2e-php/versions", {
      headers: { ...headers, "Content-Type": "application/octet-stream" },
      data: archive({
        "public/index.php": `<?php echo "php ok";`,
        "public/style.css": "body { color: black; }\n",
        "public/escape.php": `<?php echo @file_get_contents('/data/config.db') === false ? "blocked" : "open";`,
      }),
    });
    expect(v1.status(), await v1.text()).toBe(201);
    await waitRunning(api, "e2e-php", 1);

    const host = await api.post("/api/v1/hosts", {
      headers,
      data: { kind: "app", name: "E2E php", domains: [PHP_HOST], network: { mode: "everyone" }, app: { app_id: appId } },
    });
    expect(host.status(), await host.text()).toBe(201);
    phpHostId = (await host.json()).host.id;

    await expect.poll(async () => (await request("/", PHP_HOST)).body, { timeout: 10_000 }).toBe("php ok");
    const css = await request("/style.css", PHP_HOST);
    expect(css.status).toBe(200);
    expect(css.type).toMatch(/^text\/css/);
    expect((await request("/escape.php", PHP_HOST)).body).toBe("blocked");
  });

  // P18: nginx runs as its own user (uid 199000) in apps mode. Every file and socket of the blockers must reach it: the
  // scanner's marker files, the range file it includes, the CrowdSec captcha markers and the AppSec socket. Site hosts
  // (disable_symlinks on) and PHP hosts (if_not_owner) open a marker file instead of a stat.
  test("blocks, captcha and AppSec as the nginx user", async ({ page }) => {
    test.setTimeout(180_000);
    await login(page);
    const api = page.request;
    const SITE = "blocks.e2e.test";
    const status = (host: string) =>
      request("/", host).then(
        (r) => r.status,
        () => "closed",
      );
    const both = async () => `${await status(SITE)} ${await status(PHP_HOST)}`;
    const scannerSettings = async (neverPrivate: boolean) => {
      const s = await (await api.get("/api/v1/settings/scanner")).json();
      const res = await api.put("/api/v1/settings/scanner", {
        headers,
        data: {
          enabled: s.enabled,
          threshold: s.threshold,
          window_minutes: s.window_minutes,
          block_minutes: s.block_minutes,
          escalate: s.escalate,
          not_found_threshold: s.not_found_threshold,
          never_block_private: neverPrivate,
          allow_cidrs: s.allow_cidrs ?? [],
          builtin_patterns: s.builtin_patterns,
          custom_patterns: s.custom_patterns ?? [],
        },
      });
      expect(res.status(), await res.text()).toBe(200);
    };
    const releaseAll = async () => {
      const { blocks } = await (await api.get("/api/v1/scanner/blocks?state=active")).json();
      for (const b of blocks ?? []) await api.delete(`/api/v1/scanner/blocks/${b.id}`, { headers });
    };

    const created = await api.post("/api/v1/sites", { headers, data: { name: "e2e-blocks" } });
    expect(created.status(), await created.text()).toBe(201);
    const siteId: string = (await created.json()).site.id;
    const hostIds: string[] = [];
    try {
      const uploaded = await api.post("/api/v1/sites/e2e-blocks/versions", {
        headers: { ...headers, "Content-Type": "application/octet-stream" },
        data: archive({ "index.html": "<h1>blocks</h1>" }),
      });
      expect(uploaded.status(), await uploaded.text()).toBe(201);
      hostIds.push(await createHost(api, { kind: "site", name: "E2E blocks", domains: [SITE], site: { site_id: siteId } }));

      // AppSec on the PHP host: nginx asks npme's AppSec socket first. CrowdSec is off, so the check fails open (200);
      // a socket nginx cannot connect to would answer 500.
      const appsec = await api.put(`/api/v1/hosts/${phpHostId}`, {
        headers,
        data: {
          kind: "app",
          name: "E2E php",
          domains: [PHP_HOST],
          network: { mode: "everyone" },
          app: { app_id: (await getApp(api, "e2e-php")).id },
          crowdsec_appsec: true,
        },
      });
      expect(appsec.status(), await appsec.text()).toBe(200);
      await expect.poll(both, { timeout: 10_000 }).toBe("200 200");
      expect((await request("/", PHP_HOST)).body).toBe("php ok");

      // The runner reaches nginx through a private Docker bridge address: make private addresses blockable, then five
      // hits of /.env* block it automatically (marker files).
      await scannerSettings(false);
      for (let i = 0; i < 5; i++) await request("/.env", "nothing.e2e.test").catch(() => undefined);
      await expect.poll(both, { timeout: 10_000, intervals: [250] }).toBe("closed closed");
      const { blocks } = await (await api.get("/api/v1/scanner/blocks?state=active")).json();
      // every automatic block names its rule: rule:<rule id>
      const auto = (blocks ?? []).find((b: { reason: string }) => b.reason.startsWith("rule:"));
      expect(auto, JSON.stringify(blocks)).toBeTruthy();
      const ip: string = auto.ip;
      expect(ip).toMatch(/^\d+\.\d+\.\d+\.\d+$/);
      expect((await api.delete(`/api/v1/scanner/blocks/${auto.id}`, { headers })).status()).toBe(200);
      await expect.poll(both, { timeout: 5_000, intervals: [250] }).toBe("200 200");

      // A range block goes into the range file and an nginx reload (at most every 10 s).
      const range = `${ip.split(".").slice(0, 3).join(".")}.0/24`;
      const blocked = await api.post("/api/v1/scanner/blocks", { headers, data: { ip: range, note: "e2e range" } });
      expect(blocked.status(), await blocked.text()).toBe(201);
      await expect.poll(both, { timeout: 25_000, intervals: [500] }).toBe("closed closed");
      expect((await api.delete(`/api/v1/scanner/blocks/${(await blocked.json()).block.id}`, { headers })).status()).toBe(200);
      await expect.poll(both, { timeout: 25_000, intervals: [500] }).toBe("200 200");
      await scannerSettings(true);

      // A CrowdSec captcha marker (written here by hand as npme's user; no LAPI in this test): the request goes to the
      // captcha socket. Without a captcha provider the page lets the address through at once (303 back, marker gone).
      for (const host of [SITE, PHP_HOST]) {
        inContainer(`touch /tmp/npme/blocks-captcha/${ip}`, "10001");
        const r = await request("/", host);
        expect(r.status, `${host}: ${r.body}`).toBe(303);
        expect(await status(host)).toBe(200);
      }
    } finally {
      try {
        await releaseAll();
        await scannerSettings(true);
      } catch (e) {
        console.warn(e);
      }
      await cleanup(api, hostIds, "", `sites/${siteId}`);
    }
  });

  test("git site build", async ({ page }) => {
    test.setTimeout(420_000);
    await login(page);
    const api = page.request;
    const HOST = "vite.e2e.test";
    const created = await api.post("/api/v1/sites", { headers, data: { name: "e2e-vite" } });
    expect(created.status(), await created.text()).toBe(201);
    const siteId: string = (await created.json()).site.id;
    let sourceId = "";
    const hostIds: string[] = [];
    try {
      sourceId = await connect(api, "site", "e2e-vite", "vite-like-site");
      const b1 = await buildNow(api, sourceId);
      expect(b1.commit.sha).toMatch(/^[0-9a-f]{40}$/);
      const { log } = await (await api.get(`/api/v1/builds/${b1.id}/log`)).json();
      for (const stage of ["install", "build", "package"]) expect(log).toContain(`==> ${stage}:`);

      hostIds.push(await createHost(api, { kind: "site", name: "E2E vite", domains: [HOST], site: { site_id: siteId } }));
      await expect.poll(async () => (await request("/", HOST)).body, { timeout: 10_000 }).toContain(`sha ${b1.commit.sha}`);

      // A new commit, built at once (the poll would take two minutes).
      const sha = await pushCommit("vite-like-site");
      expect(sha).not.toBe(b1.commit.sha);
      const b2 = await buildNow(api, sourceId);
      expect(b2.commit.sha).toBe(sha);
      await expect.poll(async () => (await request("/", HOST)).body, { timeout: 10_000 }).toContain(`sha ${sha}`);
    } finally {
      await cleanup(api, hostIds, sourceId, `sites/${siteId}`);
    }
  });

  test("hostile build", async ({ page }) => {
    test.setTimeout(300_000);
    await login(page);
    const api = page.request;
    const HOST = "hostile.e2e.test";
    const created = await api.post("/api/v1/sites", { headers, data: { name: "e2e-hostile" } });
    expect(created.status(), await created.text()).toBe(201);
    const siteId: string = (await created.json()).site.id;
    let sourceId = "";
    const hostIds: string[] = [];
    try {
      sourceId = await connect(api, "site", "e2e-hostile", "hostile-site");
      await buildNow(api, sourceId);
      hostIds.push(await createHost(api, { kind: "site", name: "E2E hostile", domains: [HOST], site: { site_id: siteId } }));
      await expect.poll(async () => (await request("/", HOST)).body, { timeout: 10_000 }).toContain("config: EACCES");
      // The build started a detached sleep 600; after the build no process of a site build uid is left.
      expect((await request("/", HOST)).body).toContain("sleep: started");
      await expect.poll(() => processUIDs().filter((u) => u >= 210001 && u <= 219999), { timeout: 15_000, intervals: [500] }).toEqual([]);
    } finally {
      await cleanup(api, hostIds, sourceId, `sites/${siteId}`);
    }
  });

  test("git app build and a preview", async ({ page }) => {
    test.setTimeout(420_000);
    await login(page);
    const api = page.request;
    const HOST = "gitapp.e2e.test";
    const created = await api.post("/api/v1/apps", {
      headers,
      data: { name: "e2e-git-app", runtime: { kind: "node", version: nodeVersion }, config: { start_command: "npm start" } },
    });
    expect(created.status(), await created.text()).toBe(201);
    const appId: string = (await created.json()).app.id;
    let sourceId = "";
    const hostIds: string[] = [];
    try {
      sourceId = await connect(api, "app", "e2e-git-app", "node-app");
      await buildNow(api, sourceId);
      await waitRunning(api, "e2e-git-app", 1);
      hostIds.push(await createHost(api, { kind: "app", name: "E2E git app", domains: [HOST], app: { app_id: appId } }));
      await expect.poll(async () => (await request("/", HOST)).body, { timeout: 10_000 }).toBe("git v1");

      // A preview of branch feature-x: found by the poll (30 s), built and started as its own uid.
      const updated = await api.put(`/api/v1/git-sources/${sourceId}`, {
        headers,
        data: {
          repo_url: `${GIT_URL}/node-app.git`,
          auth: { kind: "none" },
          branch: "main",
          poll_interval_seconds: 30,
          previews: { enabled: true, branches: ["*"] },
        },
      });
      expect(updated.status(), await updated.text()).toBe(200);
      await pushCommit("node-app", "feature-x");
      let slug = "";
      await expect
        .poll(
          async () => {
            const { previews } = await (await api.get(`/api/v1/git-sources/${sourceId}/previews`)).json();
            const p = (previews ?? []).find((x: { branch: string }) => x.branch === "feature-x");
            if (p?.status === "failed") throw new Error(`preview build failed: ${JSON.stringify(p)}`);
            slug = p?.slug ?? "";
            return p?.status;
          },
          { timeout: 240_000, intervals: [2_000] },
        )
        .toBe("succeeded");

      hostIds.push(
        await createHost(api, { kind: "app", name: "E2E git app previews", domains: ["*.preview.e2e.test"], app: { app_id: appId, previews: true } }),
      );
      const previewHost = `${slug}.preview.e2e.test`;
      await expect.poll(async () => (await request("/", previewHost)).body, { timeout: 30_000 }).toBe("git v1");
      // The preview cannot read the production data folder.
      expect((await request("/probe", previewHost)).body).toBe("EACCES");

      // Owners and modes on the real kernel: the preview folders belong to the preview uid (not the app uid; data
      // with group G = the nginx group 199000 (P18: nginx runs as its own user in apps mode) and 0710 like the app's),
      // and the instance wrote into its own home and tmp (Landlock grants). The files inside the 0700 folders are
      // checked as the preview uid.
      const stat = (paths: string[], user = "0") =>
        inContainer(`stat -c '%u %g %a' ${paths.join(" ")}`, user)
          .trim()
          .split("\n");
      const appDir = `/data/apps/${appId}`;
      const previewDir = `${appDir}/previews/${slug}`;
      const appUID = Number(stat([`${appDir}/home`])[0].split(" ")[0]);
      const dirs = stat(["data", "home", "tmp"].map((d) => `${previewDir}/${d}`));
      const previewUID = Number(dirs[0].split(" ")[0]);
      expect(previewUID).toBeGreaterThan(200000);
      expect(previewUID).not.toBe(appUID);
      expect(dirs).toEqual([`${previewUID} 199000 710`, `${previewUID} ${previewUID} 700`, `${previewUID} ${previewUID} 700`]);
      expect(stat([`${previewDir}/home/started`, `${previewDir}/tmp/started`], String(previewUID)).map((l) => l.split(" ")[0])).toEqual([
        String(previewUID),
        String(previewUID),
      ]);
      expect(processUIDs()).toEqual(expect.arrayContaining([appUID, previewUID]));
      // P14-U: the preview was built as the preview uid in its own build folder, never in the production workspace
      // (whose folders stay the app uid's).
      expect(stat(["src", "home", "tmp"].map((d) => `${previewDir}/build/${d}`))).toEqual(
        Array(3).fill(`${previewUID} ${previewUID} 700`),
      );
      expect(stat(["src", "home", "tmp"].map((d) => `/data/builds/${sourceId}/${d}`))).toEqual(Array(3).fill(`${appUID} ${appUID} 700`));
    } finally {
      await cleanup(api, hostIds, sourceId, `apps/${appId}`);
    }
  });

  // P18: app files in backups. The PHP app is deleted after the backup, so the restore extracts its version again (as the
  // app uid into a new setgid version folder): the files must get group G = the nginx group, so nginx still serves them.
  test("backup and restore of app files", async ({ page }) => {
    test.setTimeout(8 * 60_000);
    await login(page);
    const api = page.request;
    const appId: string = (await getApp(api, "e2e-php")).id;

    const started = await api.post("/api/v1/backups", { headers, data: { include_analytics: false, include_apps: true } });
    expect(started.status(), await started.text()).toBe(202);
    let name = "";
    await expect
      .poll(
        async () => {
          const { backups, running } = await (await api.get("/api/v1/backups")).json();
          const b = (backups ?? []).find((x: { kind: string; includes_apps: boolean }) => x.kind === "manual" && x.includes_apps);
          name = b && !running ? b.name : "";
          return name !== "" ? b.apps.apps : 0;
        },
        { timeout: 120_000, intervals: [1_000] },
      )
      .toBeGreaterThan(0);

    expect((await api.delete(`/api/v1/hosts/${phpHostId}`, { headers })).ok()).toBe(true);
    const deleted = await api.delete("/api/v1/apps/e2e-php", { headers });
    expect(deleted.status(), await deleted.text()).toBe(200);
    expect(inContainer(`test -e /data/apps/${appId} && echo present || echo gone`).trim()).toBe("gone");

    const prepared = await api.post(`/api/v1/backups/${name}/restore-preparation`, { headers });
    expect(prepared.status(), await prepared.text()).toBe(202);
    await expect
      .poll(
        async () => {
          const r = await (await api.get("/api/v1/backups/restore")).json();
          if (r.state === "failed") throw new Error(`restore preparation failed: ${r.error}`);
          return r.state;
        },
        { timeout: 120_000, intervals: [1_000] },
      )
      .toBe("ready");
    const confirmed = await api.post("/api/v1/backups/restore/confirm", { headers, data: { name, include_analytics: false } });
    expect(confirmed.status(), await confirmed.text()).toBe(202);

    // npme restarts in the same container: wait for the login page of the restored instance.
    await expect
      .poll(
        async () => {
          await new Promise((ok) => setTimeout(ok, 2_000));
          return (await api.get("/api/v1/auth/me").catch(() => undefined))?.status() ?? 0;
        },
        { timeout: 5 * 60_000, intervals: [1_000] },
      )
      .toBe(401);
    await login(page);
    // the deploy state is in memory only: after the restart the app just runs its restored version
    await expect
      .poll(
        async () => {
          const a = await getApp(page.request, "e2e-php");
          return `${a.state} #${a.active_version?.number ?? 0}`;
        },
        { timeout: 120_000, intervals: [1_000] },
      )
      .toBe("running #1");
    await expect.poll(async () => (await request("/", PHP_HOST)).body, { timeout: 30_000 }).toBe("php ok");
    const css = await request("/style.css", PHP_HOST);
    expect(css.status).toBe(200);

    // owners on the real kernel: the restored version folder belongs to the app uid with group 199000 and setgid, and so
    // does every restored file (inherited from the folder)
    const { app } = await (await page.request.get("/api/v1/apps/e2e-php")).json();
    const vdir = `/data/apps/${appId}/versions/${app.active_version.id}`;
    const appUID = Number(inContainer(`stat -c %u /data/apps/${appId}/home`).trim());
    expect(appUID).toBeGreaterThan(200000);
    expect(inContainer(`stat -c '%u %g %A' ${vdir}`).trim()).toBe(`${appUID} 199000 drwxr-s---`);
    expect(inContainer(`stat -c '%u %g' ${vdir}/app/public/style.css`, String(appUID)).trim()).toBe(`${appUID} 199000`);
    expect(inContainer(`stat -c '%u %g %a' /data/apps/${appId}/data`).trim()).toBe(`${appUID} 199000 710`);
  });

  test("delete hosts, apps and runtimes", async ({ page }) => {
    test.setTimeout(120_000);
    await login(page);
    const api = page.request;
    for (const id of [nodeHostId, phpHostId]) expect((await api.delete(`/api/v1/hosts/${id}`, { headers })).ok()).toBe(true);
    for (const name of ["e2e-node", "e2e-php"]) {
      const res = await api.delete(`/api/v1/apps/${name}`, { headers });
      expect(res.status(), await res.text()).toBe(200);
    }
    for (const [kind, version] of [
      ["node", nodeVersion],
      ["php", PHP_VERSION],
    ]) {
      const res = await api.delete(`/api/v1/runtimes/${kind}/${version}`, { headers });
      expect(res.status(), await res.text()).toBe(200);
    }
    const { installed } = await (await api.get("/api/v1/runtimes")).json();
    expect(installed ?? []).toEqual([]);
  });
});
