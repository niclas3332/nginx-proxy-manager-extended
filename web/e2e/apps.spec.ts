import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import { mkdirSync, writeFileSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { tarBytes } from "../src/features/sites/tar";

// Apps end-to-end (`make e2e-apps`): a fresh container with NPME_APPS=on and the apps flags (root start, SETUID,
// SETGID, KILL, CHOWN). Downloads Node.js from nodejs.org and PHP from static-php.dev, deploys a Node app (with a
// build, a secret and a zero-downtime switch) and a PHP app, and checks them through nginx and the UI.
// Never runs with the smoke tests (both claim the instance).

test.skip(!process.env.NPME_E2E_APPS, "set NPME_E2E_APPS=1 (make e2e-apps)");

const USER = "admin";
const PASSWORD = "e2e-Password-123";
const HTTP_PORT = 18180;
const PHP_VERSION = "8.4.23";
const NODE_HOST = "node.e2e.test";
const PHP_HOST = "php.e2e.test";
const SECRET = "e2e-not-a-real-secret";
const headers = { "X-NPME-Request": "1" };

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
