import { defineConfig, devices } from "@playwright/test";

const keycloakUrl = process.env.KEYCLOAK_BASE_URL ?? "http://127.0.0.1:18081";

export default defineConfig({
  testDir: "./test",
  timeout: 60_000,
  expect: { timeout: 15_000 },
  workers: 1,
  fullyParallel: false,
  reporter: "list",
  use: {
    ...devices["Desktop Chrome"],
    baseURL: keycloakUrl,
    headless: true,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
  },
});
