import { defineConfig, devices } from "@playwright/test";

const PORT = 3301;

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  reporter: [["list"]],
  timeout: 60_000,
  use: { baseURL: "http://localhost:" + PORT, trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 } }],
  webServer: {
    command: "node e2e/start-server.mjs",
    port: PORT,
    reuseExistingServer: false,
    timeout: 120_000,
    env: { PORT: String(PORT), DATABASE_URL: "file:./.data/e2e.db", APP_URL: "http://localhost:" + PORT }
  }
});
