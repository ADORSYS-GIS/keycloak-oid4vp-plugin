import { expect, test } from "@playwright/test";
import { openEudiHubPage, portalToken, selectAdminTheme } from "./support";

const organizationsUrl = "**/admin/realms/test/eudi-hub/organizations";
const certificateUrl = "**/admin/realms/test/eudi-hub/access-certificate";

const organizationsResponse = (organizations: unknown[]) => ({ organizations });

const testOrganizations = [
  {
    id: "organization-alpha",
    name: "Alpha Organization",
    environments: ["sandbox", "live"],
    supportUris: ["https://alpha.example.test", "https://alpha-alt.example.test"],
  },
  {
    id: "organization-beta",
    name: "Beta Organization",
    environments: ["sandbox"],
    supportUris: ["https://beta.example.test"],
  },
];

test.describe("EUDI Hub access-certificate retrieval", () => {
  test.beforeEach(async ({ page, request }) => {
    await selectAdminTheme(request);
    await openEudiHubPage(page);
  });

  test("loads the user's organization and makes the request form ready", async ({ page }) => {
    const submit = page.getByTestId("eudiHubAccessCertificate-save");
    await expect(submit).toBeDisabled();

    await page.getByTestId("eudiHubToken").fill(portalToken("organizations-options"));

    const organization = page.getByTestId("eudiHubOrganizationId");
    await expect(organization).toContainText("Stub Org");
    await expect(page.getByTestId("eudiHubEnvironment")).toBeVisible();
    await expect(page.getByTestId("eudiHubSupportUri")).toBeVisible();
    await expect(submit).toBeEnabled();
  });

  test("keeps the request disabled for malformed and incomplete JWTs", async ({ page }) => {
    const submit = page.getByTestId("eudiHubAccessCertificate-save");
    const token = page.getByTestId("eudiHubToken");

    for (const value of ["not-a-jwt", "header.payload", "header.payload."]) {
      await token.fill(value);
      await expect(submit).toBeDisabled();
    }
  });

  test("shows an organization error and recovers when refresh is clicked", async ({ page }) => {
    let attempts = 0;
    await page.route(organizationsUrl, async (route) => {
      attempts += 1;
      if (attempts === 1) {
        await route.fulfill({
          status: 503,
          contentType: "application/json",
          body: JSON.stringify({ error_description: "Temporary Hub outage" }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          organizationsResponse([
            {
              id: "recovered-organization",
              name: "Recovered Organization",
              environments: ["sandbox"],
              supportUris: ["https://recovered.example.test"],
            },
          ]),
        ),
      });
    });

    await page.getByTestId("eudiHubToken").fill(portalToken("org-error"));
    await expect(
      page.getByText(/Could not load organizations:.*Temporary Hub outage/),
    ).toBeVisible();
    await page.getByTestId("eudiHubOrganizationsRefresh").click();

    await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Recovered Organization");
    await expect(page.getByTestId("eudiHubAccessCertificate-save")).toBeEnabled();
    expect(attempts).toBe(2);
  });

  test("ignores an organization response made stale by changing the portal token", async ({
    page,
  }) => {
    let releaseOldResponse!: () => void;
    let resolveOldStarted!: () => void;
    let resolveOldFinished!: () => void;
    const oldResponseGate = new Promise<void>((resolve) => {
      releaseOldResponse = resolve;
    });
    const oldResponseStarted = new Promise<void>((resolve) => {
      resolveOldStarted = resolve;
    });
    const oldResponseFinished = new Promise<void>((resolve) => {
      resolveOldFinished = resolve;
    });

    await page.route(organizationsUrl, async (route) => {
      const requestToken = (route.request().postDataJSON() as { token: string }).token;
      const isOldToken = requestToken.startsWith("stale-old-");
      if (isOldToken) {
        resolveOldStarted();
        await oldResponseGate;
      }
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          organizationsResponse([
            {
              id: isOldToken ? "old-organization" : "current-organization",
              name: isOldToken ? "Old Organization" : "Current Organization",
              environments: ["sandbox"],
              supportUris: ["https://current.example.test"],
            },
          ]),
        ),
      });
      if (isOldToken) {
        resolveOldFinished();
      }
    });

    const token = page.getByTestId("eudiHubToken");
    await token.fill(portalToken("stale-old"));
    await oldResponseStarted;
    await token.fill(portalToken("stale-current"));
    await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Current Organization");

    releaseOldResponse();
    await oldResponseFinished;
    await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Current Organization");
    await expect(page.getByTestId("eudiHubOrganizationId")).not.toContainText("Old Organization");
  });

  test("updates organization-specific choices and uses a single option without a selector", async ({
    page,
  }) => {
    await page.route(organizationsUrl, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(organizationsResponse(testOrganizations)),
      });
    });

    let submitted: Record<string, unknown> | undefined;
    await page.route(certificateUrl, async (route) => {
      submitted = route.request().postDataJSON() as Record<string, unknown>;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          accessCertificate: "dGVzdC1jZXJ0aWZpY2F0ZQ==",
          name: "Beta Certificate",
        }),
      });
    });

    await page.getByTestId("eudiHubToken").fill(portalToken("organization-options"));
    const organization = page.getByTestId("eudiHubOrganizationId");
    await expect(organization).toContainText("Alpha Organization");
    await page.getByTestId("eudiHubEnvironment").selectOption("live");
    await page.getByTestId("eudiHubSupportUri").selectOption("https://alpha-alt.example.test");

    await organization.selectOption("organization-beta");
    await expect(page.getByTestId("eudiHubEnvironment")).toHaveCount(0);
    await expect(page.getByTestId("eudiHubSupportUri")).toHaveCount(0);
    await page.getByTestId("eudiHubAccessCertificate-save").click();

    await expect(page.getByTestId("eudiHubAccessCertificate")).toBeVisible();
    expect(submitted).toMatchObject({
      organizationId: "organization-beta",
      environment: "sandbox",
      supportUri: "https://beta.example.test",
    });
  });

  test("shows accessible names for the organization form controls and result", async ({ page }) => {
    await page.route(organizationsUrl, (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(organizationsResponse(testOrganizations)),
      }),
    );
    await page.route(certificateUrl, (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ accessCertificate: "dGVzdC1jZXJ0aWZpY2F0ZQ==", name: "Accessible" }),
      }),
    );

    await page.getByTestId("eudiHubToken").fill(portalToken("accessible"));
    const organization = page.getByRole("combobox", { name: "Organization" });
    await expect(page.getByRole("textbox", { name: "Portal access token" })).toBeVisible();
    await expect(organization).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Environment" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Support URI" })).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Certificate name" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Request certificate" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Reset" })).toBeVisible();

    await organization.focus();
    await page.keyboard.press("ArrowDown");
    await expect(organization).toHaveValue("organization-beta");

    const requestButton = page.getByRole("button", { name: "Request certificate" });
    await requestButton.focus();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("textbox", { name: "Access certificate" })).toBeVisible();

    await page.getByRole("button", { name: "Reset" }).focus();
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("eudiHubAccessCertificate")).toHaveCount(0);
  });

  test("shows the certificate returned by a successful request", async ({ page }) => {
    await page.getByTestId("eudiHubToken").fill(portalToken("create"));
    await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Stub Org");
    await page.getByTestId("eudiHubName").fill("Playwright Issued Certificate");
    await page.getByTestId("eudiHubAccessCertificate-save").click();

    const certificate = page.getByTestId("eudiHubAccessCertificate");
    await expect(certificate).toBeVisible();
    await expect(certificate).not.toHaveValue("");
    await expect(page.getByTestId("eudiHubName")).toHaveValue("Playwright Issued Certificate");
  });

  test("shows the existing certificate reused after a duplicate response", async ({ page }) => {
    await page.getByTestId("eudiHubToken").fill(portalToken("duplicate"));
    await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Stub Org");
    await page.getByTestId("eudiHubName").fill("Requested Certificate Name");
    await page.getByTestId("eudiHubAccessCertificate-save").click();

    const certificate = page.getByTestId("eudiHubAccessCertificate");
    await expect(certificate).toBeVisible();
    await expect(certificate).not.toHaveValue("");
    await expect(page.getByTestId("eudiHubName")).toHaveValue("Existing Stub Certificate");
  });

  for (const tokenScenario of ["upstream-client-failure", "upstream-failure"]) {
    test(`shows ${tokenScenario === "upstream-client-failure" ? "4xx" : "5xx"} errors and leaves the form retryable`, async ({
      page,
    }) => {
      await page.getByTestId("eudiHubToken").fill(portalToken(tokenScenario));
      await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Stub Org");
      await page.getByTestId("eudiHubAccessCertificate-save").click();
      await expect(page.getByText(/Could not request the certificate:.*Stub Hub/)).toBeVisible();
      await expect(page.getByTestId("eudiHubAccessCertificate-save")).toBeEnabled();

      await page.getByTestId("eudiHubToken").fill(portalToken("create"));
      await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Stub Org");
      await page.getByTestId("eudiHubAccessCertificate-save").click();
      await expect(page.getByTestId("eudiHubAccessCertificate")).toBeVisible();
    });
  }

  test("enforces the certificate-name length limit in the browser", async ({ page }) => {
    const name = page.getByTestId("eudiHubName");
    await expect(name).toHaveAttribute("maxlength", "90");
    await name.fill("n".repeat(120));
    await expect(name).toHaveValue("n".repeat(90));
  });

  test("disables the form after success and Reset restores a fresh form", async ({ page }) => {
    await page.route(organizationsUrl, (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          organizationsResponse([
            {
              id: "reset-organization",
              name: "Reset Organization",
              environments: ["sandbox", "live"],
              supportUris: ["https://reset.example.test", "https://reset-alt.example.test"],
            },
          ]),
        ),
      }),
    );
    await page.getByTestId("eudiHubToken").fill(portalToken("create"));
    await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Reset Organization");
    await page.getByTestId("eudiHubName").fill("Reset Test Certificate");
    await page.getByTestId("eudiHubAccessCertificate-save").click();

    await expect(page.getByTestId("eudiHubAccessCertificate")).toBeVisible();
    await expect(page.getByTestId("eudiHubToken")).toBeDisabled();
    await expect(page.getByTestId("eudiHubOrganizationId")).toBeDisabled();
    await expect(page.getByTestId("eudiHubEnvironment")).toBeDisabled();
    await expect(page.getByTestId("eudiHubSupportUri")).toBeDisabled();
    await expect(page.getByTestId("eudiHubName")).toBeDisabled();

    await page.getByTestId("eudiHubAccessCertificate-reset").click();
    await expect(page.getByTestId("eudiHubAccessCertificate")).toHaveCount(0);
    await expect(page.getByTestId("eudiHubToken")).toHaveValue("");
    await expect(page.getByTestId("eudiHubOrganizationId")).toHaveValue("");
    await expect(page.getByTestId("eudiHubName")).toHaveValue(/^Access Certificate /);
    await expect(page.getByTestId("eudiHubName")).toBeEnabled();
    await expect(page.getByTestId("eudiHubAccessCertificate-save")).toBeDisabled();
  });

  for (const [scenario, responseBody] of [
    ["empty body", ""],
    ["malformed JSON", "not-json"],
    ["missing certificate", JSON.stringify({ name: "Missing certificate" })],
  ]) {
    test(`surfaces a successful response with ${scenario} as an error`, async ({ page }) => {
      await page.getByTestId("eudiHubToken").fill(portalToken("create"));
      await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Stub Org");
      await page.route(certificateUrl, (route) =>
        route.fulfill({ status: 200, contentType: "application/json", body: responseBody }),
      );
      await page.getByTestId("eudiHubAccessCertificate-save").click();

      await expect(page.getByText(/Could not request the certificate:/)).toBeVisible();
      await expect(page.getByTestId("eudiHubAccessCertificate")).toHaveCount(0);
      await expect(page.getByTestId("eudiHubAccessCertificate-save")).toBeEnabled();
    });
  }
});
