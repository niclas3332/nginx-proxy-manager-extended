import { expect, test } from "@playwright/test";

// Screenshots for docs/setup.md (`make screenshots`): claims a fresh e2e container and walks all six wizard steps.
// The container uses a Pebble ACME server (every domain validates), so step 4 issues a real certificate; steps 5 and 6
// run on https://npme.example.com:18443, which Chromium maps to 127.0.0.1. Never runs with the smoke tests (both
// claim the instance). The images must not show the setup code or a TOTP secret, so the claim page is captured
// before the code is typed and the 2FA step before the QR code is shown.

test.skip(!process.env.NPME_SCREENSHOTS, "set NPME_SCREENSHOTS=1 (make screenshots)");
test.use({
  viewport: { width: 1280, height: 800 },
  launchOptions: { args: ["--host-resolver-rules=MAP npme.example.com 127.0.0.1"] },
});

const USER = "admin";
const PASSWORD = "screenshot-Password-123";
// Not .test: some development machines resolve .test to 127.0.0.1; subdomains of example.com do not resolve.
const DOMAIN = "npme.example.com";
const DOMAIN_URL = `https://${DOMAIN}:18443`;
const shot = (name: string) => `../docs/images/setup-${name}.png`;

test("setup guide screenshots", async ({ page }) => {
  test.setTimeout(90_000);
  const code = process.env.NPME_E2E_CODE;
  expect(code, "setup code from global-setup").toBeTruthy();

  await page.goto("/");
  await expect(page).toHaveURL(/\/setup$/);
  await expect(page.getByRole("textbox", { name: "Username", exact: true })).toHaveValue(USER);
  await page.screenshot({ path: shot("claim") });

  await page.getByRole("textbox", { name: "Setup code", exact: true }).fill(code!);
  await page.getByRole("textbox", { name: "Password", exact: true }).fill(PASSWORD);
  await page.getByRole("textbox", { name: "Repeat password", exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Create account and log in" }).click();

  await expect(page).toHaveURL(/\/wizard$/);
  // On port 8081 the Account page explains that passkeys need the admin domain; the wizard step is local state, so it restarts at two-factor.
  await page.goto("/account");
  const note = page.getByText("Passkeys work only on your admin domain.");
  await expect(note).toBeVisible();
  await note.scrollIntoViewIfNeeded();
  await page.screenshot({ path: shot("passkeys-8081") });
  await page.goto("/wizard");
  await expect(page.getByRole("button", { name: "Set up two-factor login" })).toBeVisible();
  await page.screenshot({ path: shot("2fa") });

  await page.getByRole("button", { name: "Skip (not recommended)" }).click();
  await page.getByRole("textbox", { name: "Domain" }).fill(DOMAIN);
  await page.getByRole("button", { name: "Check", exact: true }).click();
  // The name does not resolve, so the check answers dns_not_found.
  await expect(page.getByText("has no DNS record yet")).toBeVisible({ timeout: 20_000 });
  // The details name the DNS server of this machine's Docker; the image shows a documentation address instead.
  await page
    .getByText(/^Details: /)
    .evaluate((el) => (el.textContent = (el.textContent ?? "").replace(/ on \S+:53:/, " on 192.0.2.53:53:")));
  await page.mouse.move(0, 0); // no hover style on the Check button
  await page.screenshot({ path: shot("domain") });

  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText(`Can the internet reach this server on port 80 for ${DOMAIN}?`)).toBeVisible();
  await page.screenshot({ path: shot("certificate") });

  // Step 3: HTTP challenge (Pebble validates every domain), step 4: admin host and the issued certificate.
  await page.getByRole("radio", { name: /^Yes/ }).click();
  await page.getByRole("button", { name: "Create certificate" }).click();
  // The step moves on as soon as host and certificate are ready, so the image shows the certificate issued first.
  await expect(page.getByText("The certificate is issued.")).toBeVisible({ timeout: 60_000 });
  await page.mouse.move(0, 0);
  await page.screenshot({ path: shot("admin-host") });
  await page.getByRole("button", { name: "Create admin host" }).click();

  // Step 5: test HTTPS on port 8081; the button that opens the domain is captured, then the domain is opened directly
  // (the button goes to port 443, the container publishes 18443).
  await expect(page.getByRole("heading", { name: "Switch to HTTPS" })).toBeVisible({ timeout: 30_000 });
  await page.getByRole("button", { name: "Test", exact: true }).click();
  await expect(page.getByText(`nginx serves a trusted certificate for ${DOMAIN}`)).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("button", { name: `Open https://${DOMAIN}` })).toBeVisible();
  await page.mouse.move(0, 0);
  await page.screenshot({ path: shot("switch") });

  // Step 6 runs on the admin domain.
  await page.goto(`${DOMAIN_URL}/wizard`);
  await page.getByRole("textbox", { name: "Username", exact: true }).fill(USER);
  await page.getByRole("textbox", { name: "Password", exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Log in", exact: true }).click();
  // The skipped two-factor step is local state of the old page, so the wizard offers it again first.
  await page.getByRole("button", { name: "Skip (not recommended)" }).click();
  await expect(page.getByRole("heading", { name: "Admin port" })).toBeVisible({ timeout: 30_000 });
  await page.getByRole("radio", { name: /^Only this machine/ }).click();
  await page.mouse.move(0, 0);
  await page.screenshot({ path: shot("admin-port") });
  await page.getByRole("button", { name: "Finish setup" }).click();
  await expect(page.getByText("Setup finished").first()).toBeVisible();
});
