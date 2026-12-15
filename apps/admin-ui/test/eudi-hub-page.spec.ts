import { expect, test } from "@playwright/test";
import {
  createRealmUser,
  deleteRealmUser,
  openAdminRealm,
  openEudiHubPage,
  openRealmAdminConsole,
  selectAdminTheme,
  selectDefaultAdminTheme,
  selectRealmAdminTheme,
} from "./support";

test.describe("EUDI Hub page", () => {
  test.beforeEach(async ({ page, request }) => {
    await selectAdminTheme(request);
    await openEudiHubPage(page);
  });

  test("appears under Configure when the realm has the OID4VP auth flow", async ({ page }) => {
    const configure = page.getByRole("region", { name: "Configure" });
    await expect(configure.getByRole("link", { name: "EUDI Hub" })).toBeVisible();
  });

  test("is hidden when the realm does not have the OID4VP auth flow", async ({ page }) => {
    await openAdminRealm(page, "master");

    const configure = page.getByRole("region", { name: "Configure" });
    await expect(configure.getByRole("link", { name: "EUDI Hub" })).toHaveCount(0);
  });

  test("is available only with the plugin admin theme enabled", async ({ page, request }) => {
    await selectDefaultAdminTheme(request);
    await openAdminRealm(page, "test");

    await expect(page.getByRole("heading", { name: "EUDI Hub" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "EUDI Hub" })).toHaveCount(0);
  });

  test("shows the expected title, subtitle, and access-certificate tab", async ({ page }) => {
    await expect(page.getByRole("heading", { name: "EUDI Hub", exact: true })).toBeVisible();
    await expect(
      page.getByText("Configure access and registration certificates for OpenID4VC."),
    ).toBeVisible();
    await expect(page.getByRole("tab", { name: "Access certificate" })).toBeVisible();
  });

  for (const roles of [["view-realm"], ["query-users"]]) {
    test(`denies the EUDI Hub to admins with only ${roles.join(", ")}`, async ({
      page,
      request,
    }) => {
      const user = await createRealmUser(request, "test", roles);
      try {
        await selectRealmAdminTheme(request, "test");
        await openRealmAdminConsole(page, "test", user);
        await expect(page.getByRole("navigation", { name: "Global" })).toBeVisible();
        await expect(page.getByRole("link", { name: "EUDI Hub" })).toHaveCount(0);

        await page.goto("/admin/test/console/#/test/eudi-hub");
        await expect(page.getByText(/Forbidden, permission needed:.*manage-realm/)).toBeVisible();
        await expect(page.getByRole("heading", { name: "EUDI Hub", exact: true })).toHaveCount(0);
      } finally {
        await deleteRealmUser(request, "test", user.id);
      }
    });
  }
});
