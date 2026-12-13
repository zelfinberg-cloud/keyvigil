import { test as base, expect, type Page } from "@playwright/test";

/** Fails the test on any console error, uncaught page error or same-origin HTTP response >= 400 (unless allowed). */
export const test = base.extend<{ guard: { problems: string[]; allow: (re: RegExp) => void } }>({
  guard: async ({ page }, use) => {
    const problems: string[] = [];
    const allowed: RegExp[] = [];
    page.on("console", (m) => {
      if (m.type() === "error" && !allowed.some((re) => re.test(m.text()))) problems.push("console: " + m.text());
    });
    page.on("pageerror", (e) => problems.push("pageerror: " + e.message));
    page.on("response", (r) => {
      const url = r.url();
      if (url.startsWith("http://localhost") && r.status() >= 400 && !allowed.some((re) => re.test(url))) problems.push("http " + r.status() + ": " + url);
    });
    await use({ problems, allow: (re) => allowed.push(re) });
    expect(problems, problems.join("\n")).toEqual([]);
  }
});

export { expect };

/** Retina screenshot (1440×900 CSS px at DPR 2 → 2880×1800) into the repo's artifacts folder. */
export async function shot(page: Page, name: string) {
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: "../../artifacts/" + name + ".png", fullPage: false });
}
