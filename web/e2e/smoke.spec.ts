import { expect, test, type Page } from "@playwright/test";
import http from "node:http";

// Smoke tests of the container image: claim, a proxy host with its nginx diff, and tracked requests in analytics.
// They share one fresh instance (`make e2e`) and run in order.

const USER = "admin";
const PASSWORD = "e2e-Password-123";
const DOMAIN = "e2e.example.test";

async function login(page: Page) {
  await page.goto("/login");
  await page.getByRole("textbox", { name: "Username", exact: true }).fill(USER);
  await page.getByRole("textbox", { name: "Password", exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Log in", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
}

/** One request to nginx's HTTP port for the e2e host; the upstream is closed, so nginx answers 502. */
function request(path: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: 18080, path, headers: { Host: DOMAIN } }, (res) => {
      res.resume();
      res.on("end", () => resolve(res.statusCode ?? 0));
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
    test.setTimeout(120_000);
    for (let i = 0; i < 5; i++) await request("/e2e-path");

    await login(page);
    await page.goto("/analytics?range=1h");
    // The card title also holds the source badge ("Pages raw").
    const pages = page.locator("section").filter({ has: page.getByRole("heading", { name: /^Pages/ }) });
    const row = pages.getByRole("button", { name: /\/e2e-path/ });
    // The overview's relative range ends at the last full minute ("until 14:05"), so the requests show up once their
    // minute has passed: up to 60 s plus the time until they are stored.
    await expect
      .poll(
        async () => {
          await page.reload();
          return row.waitFor({ timeout: 2_000 }).then(
            () => true,
            () => false,
          );
        },
        { timeout: 80_000, intervals: [1_000] },
      )
      .toBe(true);

    await row.click();
    await expect(page).toHaveURL(/path=%2Fe2e-path/);

    await page.goto("/analytics/requests");
    await expect(page.getByRole("table").getByRole("button", { name: "/e2e-path" }).first()).toBeVisible();
    await expect(page.getByRole("link", { name: "Download CSV" })).toHaveAttribute("href", /\/api\/v1\/analytics\/requests\.csv/);
  });
});
