import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import { mkdirSync, writeFileSync } from "node:fs";
import http, { type IncomingHttpHeaders } from "node:http";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { tarBytes } from "../src/features/sites/tar";

// Smoke tests of the container image: claim, a proxy host with its nginx diff, and tracked requests in analytics.
// They share one fresh instance (`make e2e`) and run in order.

const USER = "admin";
const PASSWORD = "e2e-Password-123";
const DOMAIN = "e2e.example.test";

/** Fields of the scanner settings PUT body (the GET answer has more). */
const scannerBodyKeys = [
  "enabled", "threshold", "window_minutes", "block_minutes", "escalate", "not_found_threshold", "never_block_private",
  "allow_cidrs", "allow_hosts", "builtin_patterns", "custom_patterns", "host_sweep", "default_server", "no_user_agent",
  "user_agents", "honeypot", "request_rate", "rate_limit",
] as const;

/** The scanner settings PUT body of a GET answer, with changes. */
function scannerBody(s: Record<string, unknown>, change: Record<string, unknown> = {}): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const k of scannerBodyKeys) if (s[k] !== undefined && s[k] !== null) body[k] = s[k];
  return { ...body, ...change };
}

/** Cleanup in a finally block: a failed delete is logged, never thrown (it would hide the failure of the test). */
async function tryDelete(api: APIRequestContext, path: string) {
  try {
    const res = await api.delete(path, { headers: { "X-NPME-Request": "1" } });
    if (!res.ok()) console.warn(`cleanup DELETE ${path}: HTTP ${res.status()}`);
  } catch (e) {
    console.warn(e);
  }
}

async function login(page: Page) {
  await page.goto("/login");
  await page.getByRole("textbox", { name: "Username", exact: true }).fill(USER);
  await page.getByRole("textbox", { name: "Password", exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Log in", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
}

type Answer = { status: number; body: string; headers: IncomingHttpHeaders };

/**
 * One request to nginx's HTTP port, by default for the e2e host (its upstream is closed, so nginx answers 502).
 * A blocked address gets no answer (444): the promise rejects (socket hang up).
 */
function request(path: string, host = DOMAIN, headers: Record<string, string> = {}): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: 18080, path, headers: { ...headers, Host: host } }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8"), headers: res.headers }));
    });
    req.on("error", reject);
    req.end();
  });
}

test.describe.serial("smoke", () => {
  test("claim and login", async ({ page }) => {
    const code = process.env.NPME_E2E_CODE;
    expect(code, "setup code from global-setup").toBeTruthy();

    await page.goto("/");
    await expect(page).toHaveURL(/\/setup$/);
    await page.getByRole("textbox", { name: "Setup code", exact: true }).fill(code!);
    await page.getByRole("textbox", { name: "Username", exact: true }).fill(USER);
    await page.getByRole("textbox", { name: "Password", exact: true }).fill(PASSWORD);
    await page.getByRole("textbox", { name: "Repeat password", exact: true }).fill(PASSWORD);
    await page.getByRole("button", { name: "Create account and log in" }).click();

    // The claim starts the setup wizard; its state is stored on the server, so a reload stays on the same step.
    await expect(page).toHaveURL(/\/wizard$/);
    await expect(page.getByRole("heading", { level: 1, name: "Set up npme" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Two-factor login" })).toBeVisible();
    await page.reload();
    await expect(page.getByRole("heading", { name: "Two-factor login" })).toBeVisible();
    await page.getByRole("button", { name: "Skip the wizard" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Skip the wizard" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();

    await page.getByRole("button", { name: `Account menu for ${USER}` }).click();
    await page.getByRole("menuitem", { name: "Log out" }).click();
    await expect(page).toHaveURL(/\/login$/);

    await login(page);
  });

  test("create a proxy host with a diff preview", async ({ page }) => {
    await login(page);
    await page.goto("/hosts/new?kind=proxy");
    await page.getByRole("textbox", { name: "Name", exact: true }).fill("E2E");
    const domains = page.getByRole("textbox", { name: "Domains", exact: true });
    await domains.fill(DOMAIN);
    await domains.press("Enter");
    const upstream = page.locator("section").filter({ has: page.getByRole("heading", { name: "Upstream" }) });
    await upstream.getByRole("textbox", { name: "Host", exact: true }).fill("127.0.0.1");
    await upstream.getByRole("textbox", { name: "Port", exact: true }).fill("9");

    await page.getByRole("button", { name: "Preview changes" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText(`server_name ${DOMAIN}`);
    await dialog.getByRole("button", { name: "Create host" }).click();

    await expect(page).toHaveURL(/\/hosts$/);
    await expect(page.getByRole("table").getByRole("link", { name: "E2E", exact: true })).toBeVisible();
  });

  test("analytics shows tracked requests", async ({ page }) => {
    test.setTimeout(60_000);
    for (let i = 0; i < 5; i++) await request("/e2e-path");

    await login(page);
    // The runner reaches nginx from a Docker bridge address (private): such "special" traffic is hidden by default, so
    // show it for this instance (the class is stored with each request, the setting only filters the answers).
    const settings = await (await page.request.get("/api/v1/settings/analytics")).json();
    const saved = await page.request.put("/api/v1/settings/analytics", {
      headers: { "X-NPME-Request": "1" },
      data: {
        privacy: settings.privacy,
        anonymize_days: settings.anonymize_days,
        raw_retention_days: settings.raw_retention_days,
        bots: settings.bots,
        hide: { ...settings.hide, special: false },
      },
    });
    expect(saved.status()).toBe(200);
    await page.goto("/analytics?range=1h");
    // The card title also holds the source badge ("Pages raw").
    const pages = page.locator("section").filter({ has: page.getByRole("heading", { name: /^Pages/ }) });
    const row = pages.getByRole("button", { name: /\/e2e-path/ });
    // Relative ranges include the current minute, so the requests show up once they are stored (a few seconds).
    await expect
      .poll(
        async () => {
          await page.reload();
          return row.waitFor({ timeout: 2_000 }).then(
            () => true,
            () => false,
          );
        },
        { timeout: 30_000, intervals: [1_000] },
      )
      .toBe(true);

    await row.click();
    await expect(page).toHaveURL(/filter=path%3Ais%3A%2Fe2e-path/);

    await page.goto("/analytics/requests");
    await expect(page.getByRole("table").getByRole("button", { name: "/e2e-path" }).first()).toBeVisible();
    await expect(page.getByRole("link", { name: "Download CSV" })).toHaveAttribute("href", /\/api\/v1\/analytics\/requests\.csv/);
  });

  test("analytics filter builder", async ({ page }) => {
    await login(page);
    // The requests of the previous test, with special traffic shown (setting of the previous test).
    await page.goto("/analytics/requests?range=1h");
    await page.getByRole("group", { name: "Active filters" }).getByRole("button", { name: "Filter", exact: true }).click();
    const value = page.getByRole("textbox", { name: "Path value" });
    await value.fill("e2e-pa");
    // Suggestions come from the stored requests of the range.
    await expect(page.getByRole("list", { name: "Suggestions" }).getByRole("button", { name: /\/e2e-path/ })).toBeVisible({ timeout: 15_000 });
    await value.fill("/e2e-path");
    await page.getByRole("button", { name: "Add filter" }).click();
    await expect(page).toHaveURL(/filter=path%3Ais%3A%2Fe2e-path/);
    await expect(page.getByRole("table").getByRole("button", { name: "/e2e-path" }).first()).toBeVisible();
    await expect(page.getByRole("link", { name: "Download CSV" })).toHaveAttribute("href", /filter=path%3Ais%3A%2Fe2e-path/);

    // is not: the same requests are gone
    await page.goto("/analytics/requests?range=1h&filter=path%3Anot%3A%2Fe2e-path");
    await expect(page.getByRole("button", { name: "Remove filter Path is not /e2e-path" })).toBeVisible();
    await expect(page.getByRole("table").getByRole("button", { name: "/e2e-path" })).toHaveCount(0);
  });

  test("rules, blocked user agents, CrowdSec and System pages", async ({ page }) => {
    test.setTimeout(60_000);
    await login(page);
    const api = page.request;
    const headers = { "X-NPME-Request": "1" };
    const nav = page.getByRole("navigation", { name: "Main" });

    await nav.getByRole("link", { name: "Rules", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Rules" })).toBeVisible();
    // The rules are split into tabs (owner UX round 2026-12-21): each rule card is on its tab.
    const tabs: [string, string[]][] = [
      ["Blocking rules", ["Attack paths", "Host sweep", "Default server", "No user agent"]],
      ["User agents", ["Blocked user agents"]],
      ["Honeypot", ["Honeypot hosts"]],
      ["DoS limits", ["Request rate per address", "Ban on flooding"]],
    ];
    for (const [tab, titles] of tabs) {
      await page.getByRole("tab", { name: tab, exact: true }).click();
      for (const title of titles) await expect(page.getByRole("heading", { level: 2, name: title, exact: true })).toBeVisible();
    }
    await page.getByRole("tab", { name: "User agents", exact: true }).click();

    // An own blocked user agent: nginx closes the connection of requests that send it (also from never-blocked
    // addresses like the runner's), and serves the rest as before.
    const ua = { "User-Agent": "Mozilla/5.0 (compatible; E2E-Badbot/1.0)" };
    const answer = () =>
      request("/", DOMAIN, ua).then(
        (r) => r.status,
        () => "closed",
      );
    try {
      const entry = page.getByRole("textbox", { name: "Add an own entry" });
      await entry.fill("e2e-badbot");
      await entry.press("Enter");
      await expect(page.getByRole("button", { name: "Remove e2e-badbot" })).toBeVisible();
      await page.getByRole("button", { name: "Save rules" }).click();
      await expect(page.getByText("Rules saved", { exact: true })).toBeVisible();
      await expect.poll(answer, { timeout: 15_000, intervals: [500] }).toBe("closed");
      expect((await request("/", DOMAIN, { "User-Agent": "Mozilla/5.0" })).status).toBe(502);
      const rules = await (await api.get("/api/v1/scanner/rules")).json();
      expect(rules.rules.find((r: { id: string }) => r.id === "user_agents")?.enabled).toBe(true);
    } finally {
      try {
        const s = await (await api.get("/api/v1/settings/scanner")).json();
        const userAgents = s.user_agents ?? {};
        const custom = (userAgents.custom ?? []).filter((e: { pattern: string }) => e.pattern !== "e2e-badbot");
        const res = await api.put("/api/v1/settings/scanner", { headers, data: scannerBody(s, { user_agents: { ...userAgents, custom } }) });
        if (!res.ok()) console.warn(`cleanup PUT /api/v1/settings/scanner: HTTP ${res.status()}`);
      } catch (e) {
        console.warn(e);
      }
    }
    await expect.poll(answer, { timeout: 15_000, intervals: [500] }).toBe(502);

    // CrowdSec is off: no nav item, and the page says how to set it up.
    await expect(nav.getByRole("link", { name: "Rules", exact: true })).toBeVisible();
    await expect(nav.getByRole("link", { name: "CrowdSec", exact: true })).toHaveCount(0);
    await page.goto("/crowdsec");
    await expect(page.getByText("CrowdSec is not set up", { exact: true })).toBeVisible();
    // The CrowdSec settings open in place (no detour to the Settings page).
    await page.getByRole("button", { name: "Set up CrowdSec" }).click();
    await expect(page.getByRole("dialog", { name: /^CrowdSec settings/ }).getByLabel("Local API URL")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page).toHaveURL(/\/crowdsec$/);

    // System: the current values of this instance.
    await nav.getByRole("link", { name: "System", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: "System" })).toBeVisible();
    await expect(page.getByText("Disk (data volume)", { exact: true })).toBeVisible();
  });

  // Runs after the blocked user agent test: its refused requests (blk ua) are the threats shown here.
  test("threats page and address profile", async ({ page }) => {
    test.setTimeout(150_000);
    await login(page);
    const api = page.request;

    // The refused requests reach the rollups within about a minute.
    await expect
      .poll(
        async () => {
          const t = await (await api.get("/api/v1/threats?range=24h")).json();
          return (t.rejections ?? []).find((r: { class: string }) => r.class === "ua")?.total ?? 0;
        },
        { timeout: 120_000, intervals: [2_000] },
      )
      .toBeGreaterThan(0);
    const { items } = await (await api.get("/api/v1/threats/addresses?range=24h")).json();
    const refused = (items ?? []).find((a: { rejected: number }) => a.rejected > 0);
    expect(refused, JSON.stringify(items)).toBeTruthy();

    const nav = page.getByRole("navigation", { name: "Main" });
    await nav.getByRole("link", { name: "Threats", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Threats" })).toBeVisible();
    await expect(page.getByLabel("Totals", { exact: true })).toBeVisible();
    await expect(page.getByText("Refused requests over time", { exact: true })).toBeVisible();
    await expect(page.getByText("Block conversion", { exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: refused.ip, exact: true }).first()).toBeVisible();

    await page.goto(`/threats/address/${encodeURIComponent(refused.ip)}`);
    await expect(page.getByRole("heading", { level: 1, name: "Address profile" })).toBeVisible();
    await expect(page.getByText("Timeline", { exact: true })).toBeVisible();
    await expect(page.getByText("Rule hits", { exact: true }).first()).toBeVisible();
  });

  test("notifications", async ({ page, request: api }) => {
    await login(page);
    await page.goto("/notifications");

    await page.getByRole("button", { name: "Add channel" }).first().click();
    let dialog = page.getByRole("dialog");
    await dialog.getByRole("combobox", { name: /Channel type/ }).click();
    await page.getByRole("option", { name: "ntfy", exact: true }).click();
    await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("E2E ntfy");
    await dialog.getByRole("textbox", { name: /^Server/ }).fill("http://192.0.2.1");
    await dialog.getByRole("textbox", { name: /^Topic/ }).fill("e2e-topic");
    await dialog.getByRole("button", { name: "Add channel" }).click();
    await expect(page.getByRole("table").getByText("E2E ntfy", { exact: true })).toBeVisible();

    await page.getByRole("tab", { name: "Rules", exact: true }).click();
    await page.getByRole("button", { name: "Add rule" }).first().click();
    dialog = page.getByRole("dialog");
    await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("E2E rule");
    await dialog.getByRole("checkbox", { name: "All events" }).click();
    await dialog.getByRole("checkbox", { name: "E2E ntfy" }).click();
    await dialog.getByRole("button", { name: "Add rule" }).click();
    await expect(page.getByRole("table").getByText("E2E rule", { exact: true })).toBeVisible();

    // The e2e container is reached on port 8081, not through an admin host: no Web Push there.
    await page.getByRole("tab", { name: "Channels", exact: true }).click();
    await page.getByRole("button", { name: "Add channel" }).first().click();
    dialog = page.getByRole("dialog");
    await dialog.getByRole("combobox", { name: /Channel type/ }).click();
    await page.getByRole("option", { name: "Browser push", exact: true }).click();
    await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("E2E push");
    await dialog.getByRole("button", { name: "Add channel" }).click();
    await expect(page.getByRole("table")).toContainText("Web Push works only on your admin domain");

    // The PWA files; Go's MIME table may be overridden by /etc/mime.types, so the checks are loose.
    const manifest = await api.get("/manifest.json");
    expect(manifest.status()).toBe(200);
    expect(manifest.headers()["content-type"]).toMatch(/^application\/json/);
    const sw = await api.get("/sw.js");
    expect(sw.status()).toBe(200);
    expect(sw.headers()["content-type"]).toContain("javascript");
  });

  test("uptime", async ({ page }) => {
    test.setTimeout(90_000);
    await login(page);

    /** Fills the monitor form (type already chosen), creates it, runs "Check now" and waits for the state. */
    async function createAndCheck(name: string, fill: () => Promise<void>, state: "Up" | "Down") {
      await page.getByRole("textbox", { name: "Name", exact: true }).fill(name);
      await fill();
      await page.getByRole("button", { name: "Create monitor" }).click();
      const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name }) });
      await expect(header).toBeVisible();
      await page.getByRole("button", { name: "Check now" }).click();
      await expect(header.getByText(state, { exact: true })).toBeVisible({ timeout: 15_000 });
    }

    await page.goto("/uptime");
    await page.getByRole("link", { name: "Add monitor" }).first().click();
    await createAndCheck(
      "E2E http",
      async () => {
        await page.getByRole("textbox", { name: "URL", exact: true }).fill("https://127.0.0.1:8081/healthz");
        await page.getByRole("switch", { name: "Verify the certificate" }).click();
        await page.getByRole("textbox", { name: "Keyword", exact: true }).fill("ok");
        await page.getByRole("spinbutton", { name: /^Failed checks before down/ }).fill("1");
      },
      "Up",
    );

    // Unprivileged ICMP works in the hardened container (no NET_RAW).
    await page.goto("/uptime/monitors/new");
    await page.getByRole("radio", { name: /^Ping/ }).click();
    await createAndCheck("E2E ping", () => page.getByRole("textbox", { name: "Host", exact: true }).fill("127.0.0.1"), "Up");

    await page.goto("/uptime/monitors/new");
    await page.getByRole("radio", { name: /^TCP port/ }).click();
    await createAndCheck(
      "E2E tcp",
      async () => {
        await page.getByRole("textbox", { name: "Host", exact: true }).fill("127.0.0.1");
        await page.getByRole("spinbutton", { name: /^Port/ }).fill("1");
        await page.getByRole("spinbutton", { name: /^Failed checks before down/ }).fill("1");
      },
      "Down",
    );
    // The incident is stored by the uptime writer within a few seconds.
    await page.goto("/uptime/incidents");
    const incident = page.getByRole("table").getByRole("link", { name: "E2E tcp", exact: true });
    await expect
      .poll(
        async () => {
          await page.reload();
          return incident.waitFor({ timeout: 2_000 }).then(
            () => true,
            () => false,
          );
        },
        { timeout: 20_000, intervals: [1_000] },
      )
      .toBe(true);

    // A status host and a status page that lists the http monitor as "Admin".
    await page.goto("/hosts/new?kind=status");
    await page.getByRole("textbox", { name: "Name", exact: true }).fill("E2E status");
    const domains = page.getByRole("textbox", { name: "Domains", exact: true });
    await domains.fill("status.e2e.test");
    await domains.press("Enter");
    await page.getByRole("button", { name: "Preview changes" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Create host" }).click();
    await expect(page).toHaveURL(/\/hosts$/);

    await page.goto("/uptime/status-pages");
    await page.getByRole("button", { name: "Add status page" }).first().click();
    let dialog = page.getByRole("dialog");
    await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("E2E page");
    await dialog.getByRole("combobox", { name: "Host" }).click();
    await page.getByRole("option", { name: /^E2E status/ }).click();
    await dialog.getByRole("textbox", { name: "Title", exact: true }).fill("E2E status");
    await dialog.getByRole("combobox", { name: "Add a monitor" }).click();
    await page.getByRole("option", { name: "E2E http", exact: true }).click();
    await dialog.getByRole("textbox", { name: "Label of E2E http" }).fill("Admin");
    await dialog.getByRole("button", { name: "Create status page" }).click();
    await expect(dialog).toBeHidden();

    await page.getByRole("table").getByRole("button", { name: "E2E page", exact: true }).click();
    dialog = page.getByRole("dialog");
    const preview = dialog.getByRole("region", { name: "Preview" });
    await expect(preview).toContainText("Admin");
    await expect(preview).toContainText(/operational|degraded/i);
    await dialog.getByRole("button", { name: "Cancel" }).click();

    // Other monitors may be down too (the default check of the proxy host above, upstream 127.0.0.1:9).
    await page.goto("/");
    const card = page.locator("section").filter({ has: page.getByRole("heading", { name: "Uptime", exact: true }) });
    await expect(card.getByRole("link", { name: /E2E tcp/ })).toBeVisible();
  });

  test("static site", async ({ page }) => {
    test.setTimeout(60_000);
    await login(page);
    const api = page.request;
    const headers = { "X-NPME-Request": "1" };
    const SITE_HOST = "site.e2e.test";
    const body = async (p: string) => (await request(p, SITE_HOST)).body;

    const created = await api.post("/api/v1/sites", { headers, data: { name: "e2e-site" } });
    expect(created.status()).toBe(201);
    const siteId: string = (await created.json()).site.id;
    let hostId = "";
    try {
      // Version 1 through the API: a tar.gz built like the browser builds it.
      const text = new TextEncoder();
      const archive = gzipSync(
        tarBytes(
          [
            { path: "index.html", data: text.encode("<h1>one</h1>") },
            { path: "assets/app-BXk2a9Zq.js", data: text.encode("console.log(1);") },
          ],
          Math.floor(Date.now() / 1000),
        ),
      );
      const uploaded = await api.post("/api/v1/sites/e2e-site/versions", {
        headers: { ...headers, "Content-Type": "application/octet-stream" },
        data: archive,
      });
      expect(uploaded.status()).toBe(201);

      const host = await api.post("/api/v1/hosts", {
        headers,
        data: { kind: "site", name: "E2E site", domains: [SITE_HOST], network: { mode: "everyone" }, site: { site_id: siteId, spa: true } },
      });
      expect(host.status()).toBe(201);
      hostId = (await host.json()).host.id;

      // SPA: an unknown path shows index.html; hashed assets are cached for a year.
      const deep = await request("/deep/link", SITE_HOST);
      expect(deep.status).toBe(200);
      expect(deep.body).toContain("one");
      const asset = await request("/assets/app-BXk2a9Zq.js", SITE_HOST);
      expect(asset.status).toBe(200);
      expect(asset.headers["cache-control"]).toContain("immutable");

      await page.goto("/sites");
      const row = page.getByRole("row").filter({ has: page.getByRole("link", { name: "e2e-site", exact: true }) });
      await expect(row).toContainText("#1");
      await row.getByRole("link", { name: "e2e-site", exact: true }).click();
      await expect(page.getByRole("heading", { level: 1, name: "e2e-site" })).toBeVisible();

      // Version 2 as a build folder: the browser packs it (tar.ts + CompressionStream) and uploads it.
      const dist = test.info().outputPath("dist");
      mkdirSync(path.join(dist, "assets"), { recursive: true });
      writeFileSync(path.join(dist, "index.html"), "<h1>two</h1>");
      writeFileSync(path.join(dist, "assets", "app-BXk2a9Zq.js"), "console.log(2);");
      await expect(page.getByRole("checkbox", { name: "Make live after upload" })).toBeChecked();
      await page.getByLabel("Build folder").setInputFiles(dist);
      await expect.poll(() => body("/"), { timeout: 10_000, intervals: [250] }).toContain("two");

      await page.getByRole("button", { name: "Roll back" }).click();
      await page.getByRole("dialog").getByRole("button", { name: "Roll back" }).click();
      await expect.poll(() => body("/"), { timeout: 10_000, intervals: [250] }).toContain("one");
    } finally {
      if (hostId) await tryDelete(api, `/api/v1/hosts/${hostId}`);
      await tryDelete(api, `/api/v1/sites/${siteId}`);
    }
  });

  // Needs network: the scan asks the real OSV.dev (CI has network, as the runtime installs of the apps tests).
  test("security", async ({ page }) => {
    test.setTimeout(120_000);
    await login(page);
    const api = page.request;
    const headers = { "X-NPME-Request": "1" };
    const SEC_HOST = "sec.e2e.test";

    const created = await api.post("/api/v1/sites", { headers, data: { name: "sec-e2e" } });
    expect(created.status()).toBe(201);
    const siteId: string = (await created.json()).site.id;
    let hostId = "";
    try {
      const text = new TextEncoder();
      const lockfile = JSON.stringify({
        name: "sec-e2e",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: {
          "": { name: "sec-e2e", version: "1.0.0", dependencies: { lodash: "4.17.15" } },
          "node_modules/lodash": { version: "4.17.15" },
        },
      });
      const archive = gzipSync(
        tarBytes(
          [
            { path: "index.html", data: text.encode("<h1>security</h1>") },
            { path: ".npme/package-lock.json", data: text.encode(lockfile) },
          ],
          Math.floor(Date.now() / 1000),
        ),
      );
      const uploaded = await api.post("/api/v1/sites/sec-e2e/versions", {
        headers: { ...headers, "Content-Type": "application/octet-stream" },
        data: archive,
      });
      expect(uploaded.status()).toBe(201);

      const host = await api.post("/api/v1/hosts", {
        headers,
        data: { kind: "site", name: "E2E security", domains: [SEC_HOST], network: { mode: "everyone" }, site: { site_id: siteId } },
      });
      expect(host.status()).toBe(201);
      hostId = (await host.json()).host.id;

      // The lockfile is never served.
      expect((await request("/", SEC_HOST)).status).toBe(200);
      expect((await request("/.npme/package-lock.json", SEC_HOST)).status).toBe(404);

      await page.goto("/security");
      await expect(page.getByRole("heading", { level: 1, name: "Security" })).toBeVisible();
      await page.getByRole("button", { name: "Scan now" }).click();
      const finding = page.getByRole("row").filter({ hasText: "lodash" }).filter({ hasText: "GHSA-35jh-r3h4-6jhm" });
      await expect(finding).toBeVisible({ timeout: 60_000 });

      // The sites list may come from a cached overview: reload until the badge shows.
      await page.goto("/sites");
      await expect
        .poll(
          async () => {
            const row = page.getByRole("row").filter({ has: page.getByRole("link", { name: "sec-e2e", exact: true }) });
            if (await row.getByText(/\d+ vulnerabilit(y|ies)/).isVisible()) return true;
            await page.reload();
            return false;
          },
          { timeout: 30_000, intervals: [1_000] },
        )
        .toBe(true);
    } finally {
      if (hostId) await tryDelete(api, `/api/v1/hosts/${hostId}`);
      await tryDelete(api, `/api/v1/sites/${siteId}`);
    }
  });

  // Needs gitserve (make gitserve-up, started by make e2e-test): the container reaches it as host.docker.internal.
  test("git site without build", async ({ page }) => {
    test.setTimeout(120_000);
    await login(page);
    const api = page.request;
    const headers = { "X-NPME-Request": "1" };
    const GIT_HOST = "git.e2e.test";

    const created = await api.post("/api/v1/sites", { headers, data: { name: "e2e-git" } });
    expect(created.status()).toBe(201);
    const siteId: string = (await created.json()).site.id;
    let hostId = "";
    let sourceId = "";
    try {
      // The connect wizard: a public repository, test, detection, triggers, previews, Finish starts the first build.
      await page.goto(`/sites/${siteId}/git`);
      await page.getByRole("textbox", { name: "Repository URL" }).fill("http://host.docker.internal:18190/plain-site.git");
      await page.getByRole("button", { name: "Continue", exact: true }).click();
      await expect(page.getByText("Connected", { exact: true })).toBeVisible({ timeout: 30_000 });
      await page.getByRole("button", { name: "Continue", exact: true }).click();
      await expect(page.getByText("Looking at the repository…")).toBeHidden({ timeout: 30_000 });
      await page.getByRole("button", { name: "Continue", exact: true }).click();
      await page.getByRole("button", { name: "Continue", exact: true }).click();
      await page.getByRole("button", { name: "Finish and build" }).click();
      await expect(page.getByText("Repository connected. The first build has been queued.")).toBeVisible();

      const { sources } = await (await api.get(`/api/v1/git-sources?target_kind=site&target_id=${siteId}`)).json();
      expect(sources).toHaveLength(1);
      sourceId = sources[0].id;
      let buildId = "";
      await expect
        .poll(
          async () => {
            const { builds } = await (await api.get(`/api/v1/builds?source_id=${sourceId}`)).json();
            const b = (builds ?? []).find((x: { status: string }) => x.status === "succeeded") ?? builds?.[0];
            if (b?.status === "failed") throw new Error(`build failed at ${b.stage}: ${b.error}`);
            buildId = b?.id ?? "";
            return b?.status;
          },
          { timeout: 60_000, intervals: [1_000] },
        )
        .toBe("succeeded");

      const host = await api.post("/api/v1/hosts", {
        headers,
        data: { kind: "site", name: "E2E git", domains: [GIT_HOST], network: { mode: "everyone" }, site: { site_id: siteId } },
      });
      expect(host.status(), await host.text()).toBe(201);
      hostId = (await host.json()).host.id;
      await expect.poll(async () => (await request("/", GIT_HOST)).body, { timeout: 10_000 }).toContain("git one");

      await page.goto("/builds");
      const row = page.getByRole("row").filter({ has: page.getByRole("link", { name: /^Open build \d+ of e2e-git$/ }) }).first();
      await expect(row).toContainText("Succeeded");
      await page.goto(`/builds/${buildId}`);
      await expect(page.getByRole("log", { name: /^Log of build-/ })).toContainText("==> fetch");
    } finally {
      if (hostId) await tryDelete(api, `/api/v1/hosts/${hostId}`);
      if (sourceId) await tryDelete(api, `/api/v1/git-sources/${sourceId}`);
      await tryDelete(api, `/api/v1/sites/${siteId}`);
    }
  });

  // Last test of the suite: it blocks the runner's address on port 18080 for a while, so a failure in the middle cannot
  // affect the requests or analytics counts of the tests above.
  test("errors and blocks", async ({ page }) => {
    test.setTimeout(90_000);
    await login(page);
    const api = page.request;
    const headers = { "X-NPME-Request": "1" };

    // A proxy host whose upstream refuses connections: nginx answers 502 and logs "Connection refused".
    const created = await api.post("/api/v1/hosts", {
      headers,
      data: {
        kind: "proxy",
        name: "E2E broken",
        domains: ["broken.e2e.test"],
        network: { mode: "everyone" },
        proxy: { scheme: "http", forward_host: "127.0.0.1", forward_port: 1 },
      },
    });
    expect(created.status()).toBe(201);
    const hostId: string = (await created.json()).host.id;
    for (let i = 0; i < 3; i++) expect((await request("/", "broken.e2e.test")).status).toBe(502);

    // The error row needs the error log socket, the (pid, connection) join with the access line and the storage.
    await page.goto(`/errors?host=${hostId}`);
    const refused = page.getByRole("table").getByText("Connection refused", { exact: true });
    await expect
      .poll(
        async () => {
          await page.reload();
          return refused
            .first()
            .waitFor({ timeout: 2_000 })
            .then(
              () => true,
              () => false,
            );
        },
        { timeout: 15_000, intervals: [1_000] },
      )
      .toBe(true);

    // The runner reaches nginx through a Docker bridge address (private), so private addresses must be blockable.
    // The setting moved from Settings → Scanner blocker to the Rules page (F6).
    const neverPrivate = async (on: boolean) => {
      await page.goto("/rules");
      const toggle = page.getByRole("switch", { name: "Never block private addresses" });
      await expect(toggle).toHaveAttribute("aria-checked", String(!on));
      await toggle.click();
      await page.getByRole("button", { name: "Save rules" }).click();
      await expect(page.getByText("Rules saved", { exact: true })).toBeVisible();
    };
    let restored = false;
    try {
      await neverPrivate(false);

      // Threshold 5: a request of /.env* to the default server is two hits (the path pattern and the default_server
      // rule), so three requests block the address and nginx closes the connection without an answer. The block is
      // stored by a worker, so the next requests poll until it applies.
      for (let i = 0; i < 2; i++) expect((await request("/.env", "nothing.e2e.test")).status).toBe(404);
      const answer = () =>
        request("/.env", "nothing.e2e.test").then(
          (r) => r.status,
          () => "closed",
        );
      await expect.poll(answer, { timeout: 10_000, intervals: [250] }).toBe("closed");

      await page.goto("/blocked-ips");
      const row = page.getByRole("region", { name: "Blocks" }).getByRole("row").filter({ hasText: "/.env*" });
      await expect(row).toHaveCount(1);
      // F6: an automatic block shows the rule that made it ("Rule: Attack paths" or "Rule: Default server").
      await expect(row).toContainText(/Rule: (Attack paths|Default server)/);
      await row.getByRole("button", { name: /^Unblock / }).click();
      await page.getByRole("dialog").getByRole("button", { name: "Unblock", exact: true }).click();
      // exact: Radix also renders the toast text for screen readers ("Notification Address unblocked…", 1 s).
      await expect(page.getByText("Address unblocked", { exact: true })).toBeVisible();
      await expect.poll(answer, { timeout: 5_000, intervals: [250] }).toBe(404);

      await neverPrivate(true);
      restored = true;
    } finally {
      // After a failure in the middle: turn the setting back on and release the automatic blocks through the API.
      if (!restored) {
       try {
        const s = await (await api.get("/api/v1/settings/scanner")).json();
        await api.put("/api/v1/settings/scanner", {
          headers,
          data: {
            enabled: s.enabled,
            threshold: s.threshold,
            window_minutes: s.window_minutes,
            block_minutes: s.block_minutes,
            escalate: s.escalate,
            not_found_threshold: s.not_found_threshold,
            never_block_private: true,
            allow_cidrs: s.allow_cidrs ?? [],
            builtin_patterns: s.builtin_patterns,
            custom_patterns: s.custom_patterns ?? [],
          },
        });
        const { blocks } = await (await api.get("/api/v1/scanner/blocks?state=active")).json();
        for (const b of blocks ?? []) if (b.reason !== "manual") await api.delete(`/api/v1/scanner/blocks/${b.id}`, { headers });
       } catch (e) {
        console.warn(e);
       }
      }
      await tryDelete(api, `/api/v1/hosts/${hostId}`);
    }
  });

  test("apps disabled", async ({ page }) => {
    await login(page);
    // The hardened container runs without NPME_APPS: apps are off, and /apps says how to turn them on.
    const system = await page.request.get("/api/v1/system/apps");
    expect(system.status()).toBe(200);
    expect((await system.json()).enabled).toBe(false);

    await page.goto("/apps");
    await expect(page.getByRole("heading", { name: "Apps are turned off" })).toBeVisible();
    await expect(page.getByText("--cap-add SETUID").first()).toBeVisible();
  });
  test("identity: OIDC, OAuth and CrowdSec cards", async ({ page }) => {
    await login(page);
    // Through the admin port there is no admin domain: the cards show, but OAuth and OIDC are unavailable.
    // Settings has tabs (2ba90d9): OIDC and OAuth are on "Access & login", CrowdSec on "Security".
    await page.goto("/settings?tab=access");
    await expect(page.getByText("Single sign-on (OIDC)", { exact: true })).toBeVisible();
    await expect(page.getByText("MCP clients (OAuth)", { exact: true })).toBeVisible();
    await page.goto("/settings?tab=security");
    await expect(page.getByText("CrowdSec", { exact: true }).first()).toBeVisible();

    await page.goto("/oauth/consent?request=x");
    await expect(page.getByText("Open npme through its admin domain").first()).toBeVisible();

    const wellKnown = await page.request.get("/.well-known/oauth-authorization-server");
    expect(wellKnown.status()).toBe(404);

    // The login page shows no OIDC button here.
    await page.context().clearCookies();
    await page.goto("/login");
    await expect(page.getByRole("button", { name: "Log in", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Sign in with/ })).toHaveCount(0);
  });
  // Last test of the file: a restore replaces the sessions and restarts npme, so no later test may depend on the claim.
  test("backup, restore and login again", async ({ page }) => {
    test.setTimeout(8 * 60_000);
    await login(page);
    const api = page.request;
    const headers = { "X-NPME-Request": "1" };
    const name = "restore-e2e.example.test";

    const created = await api.post("/api/v1/hosts", {
      headers,
      data: {
        kind: "proxy",
        name,
        domains: [name],
        network: { mode: "everyone" },
        proxy: { scheme: "http", forward_host: "127.0.0.1", forward_port: 1 },
      },
    });
    expect(created.status()).toBe(201);
    const hostId: string = (await created.json()).host.id;

    await page.goto("/backups");
    await expect(page.getByRole("heading", { level: 1, name: "Backups" })).toBeVisible();
    await page.getByRole("button", { name: "Create backup" }).click();
    // The backup runs in the background; the list shows it when it is written.
    const manual = page.getByRole("row").filter({ hasText: "-manual.npmebak" });
    await expect(manual).toHaveCount(1, { timeout: 120_000 });
    const backupName = (await manual.getByRole("button", { name: /^Restore / }).getAttribute("aria-label"))!.replace(/^Restore /, "");

    expect((await api.delete(`/api/v1/hosts/${hostId}`, { headers })).ok()).toBe(true);
    expect((await (await api.get("/api/v1/hosts")).json()).hosts.some((h: { name: string }) => h.name === name)).toBe(false);

    await manual.getByRole("button", { name: `Restore ${backupName}` }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByText("All current settings, hosts, users and tokens are replaced by the backup.")).toBeVisible({ timeout: 60_000 });
    const confirm = dialog.getByRole("button", { name: "Restore and restart" });
    await expect(confirm).toBeDisabled();
    await dialog.getByRole("textbox", { name: /Type restore to confirm/ }).fill("restore");
    await confirm.click();

    // npme restarts; the dialog waits and then sends the user to the login.
    await expect(page).toHaveURL(/\/login\?restored=1&next=%2Fbackups$/, { timeout: 6 * 60_000 });
    await expect(page.getByText("npme restarted, or your session ended. Log in (with an account from the backup after a restore) to see the result on the Backups page.")).toBeVisible();
    await login(page);

    const hosts = (await (await page.request.get("/api/v1/hosts")).json()).hosts as { name: string }[];
    expect(hosts.some((h) => h.name === name)).toBe(true);
    await page.goto("/backups");
    await expect(page.getByRole("row").filter({ hasText: "-pre_restore.npmebak" })).not.toHaveCount(0);
  });
});
