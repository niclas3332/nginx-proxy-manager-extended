import { expect, test } from "@playwright/test";

// Screenshots for docs/setup.md (`make screenshots`): claims a fresh e2e container and walks the first wizard steps.
// Never runs with the smoke tests (both claim the instance). The images must not show the setup code or a TOTP
// secret, so the claim page is captured before the code is typed and the 2FA step before the QR code is shown.

test.skip(!process.env.NPME_SCREENSHOTS, "set NPME_SCREENSHOTS=1 (make screenshots)");
test.use({ viewport: { width: 1280, height: 800 } });

const USER = "admin";
const PASSWORD = "screenshot-Password-123";
// Not .test: some development machines resolve .test to 127.0.0.1; subdomains of example.com do not resolve.
const DOMAIN = "npme.example.com";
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

  // On port 8081 the Account page explains that passkeys need the admin domain.
  await page.goto("/account");
  const note = page.getByText("Passkeys work only on your admin domain.");
  await expect(note).toBeVisible();
  await note.scrollIntoViewIfNeeded();
  await page.screenshot({ path: shot("passkeys-8081") });
});
