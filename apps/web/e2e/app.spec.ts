import { expect, shot, test } from "./fixtures";

test.describe.serial("KeyVigil web", () => {
  test("landing: hero, pricing, CSP", async ({ page, guard }) => {
    void guard;
    const res = await page.goto("/");
    expect(res?.status()).toBe(200);
    expect(res?.headers()["content-security-policy"]).toMatch(/script-src 'self' 'nonce-/);
    await expect(page.getByRole("heading", { level: 1 })).toContainText("signing keys change");
    await expect(page.getByTestId("pricing")).toContainText("$49");
    await expect(page.getByTestId("pricing")).toContainText("$399");
    await expect(page.getByText("simulated", { exact: false }).first()).toBeVisible();
    await shot(page, "landing");
  });

  test("dashboard: six simulated issuers, worst first", async ({ page, guard }) => {
    void guard;
    await page.goto("/");
    await page.getByTestId("cta-demo").click();
    await expect(page).toHaveURL(/\/dashboard$/);
    await expect(page.getByTestId("sim-banner")).toBeVisible();
    await expect(page.getByTestId("issuer-row")).toHaveCount(6);
    await expect(page.getByTestId("issuer-row").first()).toContainText("Fabrikam");
    await shot(page, "dashboard");
  });

  test("issuer: lifecycle chart, verified chain, filtered timeline", async ({ page, guard }) => {
    void guard;
    await page.goto("/dashboard");
    await page.getByTestId("issuer-row").filter({ hasText: "Contoso" }).getByRole("link").first().click();
    await expect(page).toHaveURL(/\/issuers\/contoso/);
    await expect(page.getByTestId("lifecycle-chart")).toBeVisible();
    await expect(page.getByTestId("chain-status")).toContainText("Chain verified");
    await expect(page.getByTestId("event-item").first()).toBeVisible();
    await shot(page, "issuer");
  });

  test("diff viewer: hard cut-over with kid reuse", async ({ page, guard }) => {
    void guard;
    await page.goto("/diff/fabrikam?from=181&to=182");
    await expect(page.getByTestId("event-list")).toContainText("kid reused");
    await expect(page.getByTestId("event-list")).toContainText("Hard cut-over");
    await shot(page, "diff");
  });

  test("alert rules: create a rule and preview a signed payload", async ({ page, guard }) => {
    void guard;
    await page.goto("/alerts");
    await expect(page.getByTestId("rule")).toHaveCount(2);
    await page.getByLabel("Name").fill("E2E pager");
    await page.getByRole("button", { name: "kid_reuse" }).click();
    await page.getByLabel(/Webhook URL/).fill("https://hooks.example.com/e2e");
    await page.getByTestId("create-rule").click();
    await expect(page.getByTestId("rule")).toHaveCount(3);
    await expect(page.getByTestId("rule").filter({ hasText: "E2E pager" })).toBeVisible();
    await page.getByTestId("rule").first().getByRole("button", { name: /payload/i }).click();
    await expect(page.getByTestId("payload").first()).toContainText("keyvigil.alert.v1");
    await shot(page, "alerts");
    const del = page.getByTestId("rule").filter({ hasText: "E2E pager" }).getByRole("button", { name: "Delete" });
    await del.click();
    await expect(page.getByTestId("rule")).toHaveCount(2);
  });

  test("public archive pages", async ({ page, guard }) => {
    void guard;
    await page.goto("/archive");
    await expect(page.getByTestId("archive-list")).toContainText("Woodgrove");
    await shot(page, "archive");
    await page.goto("/archive/woodgrove");
    await expect(page.getByTestId("archive-chain")).toBeVisible();
    await expect(page.getByText("Issuer identifier changed").first()).toBeVisible();
  });

  test("verify: valid sample, then tampered", async ({ page, guard }) => {
    void guard;
    await page.goto("/verify");
    await page.getByTestId("load-sample").click();
    await page.getByTestId("verify").click();
    await expect(page.getByTestId("verify-status")).toContainText("VALID");
    await shot(page, "verify");
    await page.getByTestId("tamper").click();
    await page.getByTestId("verify").click();
    await expect(page.getByTestId("verify-status")).toContainText("INVALID");
    await page.getByTestId("load-chain").click();
    await page.getByTestId("verify").click();
    await expect(page.getByTestId("verify-status")).toContainText("VALID");
  });

  test("settings: billing not configured returns a clear message", async ({ page, guard }) => {
    guard.allow(/\/api\/billing\/checkout/);
    guard.allow(/503/);
    await page.goto("/settings");
    await expect(page.getByTestId("billing-unconfigured")).toBeVisible();
    await page.getByTestId("checkout-team").click();
    await expect(page.getByTestId("checkout-msg-team")).toContainText(/not configured/i);
    await shot(page, "settings");
  });

  test("revocation reality: per-CA lag chart, table and nav", async ({ page, guard }) => {
    void guard;
    await page.goto("/dashboard");
    await page.getByRole("link", { name: "Revocation" }).first().click();
    await expect(page).toHaveURL(/\/revocation$/);
    await expect(page.getByTestId("revocation-chart")).toBeVisible();
    await expect(page.getByTestId("revocation-chart").locator("circle")).toHaveCount(11);
    await expect(page.getByTestId("row-cobalt")).toContainText("SIMULATED");
    await expect(page.getByTestId("row-cobalt")).toContainText("46.67 h");
    await expect(page.getByTestId("row-cobalt")).toContainText("+24 h");
    await expect(page.getByTestId("row-aurora")).toContainText("fresh");
    await expect(page.getByTestId("kpi-chains")).toContainText("All verify");
    await expect(page.getByText(/simulated/i).first()).toBeVisible();
    await shot(page, "revocation");
  });

  test("mobile: responsive issuer page", async ({ page, guard }) => {
    void guard;
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/issuers/contoso");
    await expect(page.getByTestId("lifecycle-chart")).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow).toBeLessThanOrEqual(1);
    await page.screenshot({ path: "../../artifacts/mobile.png" });
  });
});
