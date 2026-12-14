import { expect, test, type Page } from "@playwright/test";
import {
  getStoredAccessCertificate,
  openEudiHubPage,
  portalToken,
  selectAdminTheme,
} from "./support";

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

type Organization = {
  id: string;
  name: string;
  environments: string[];
  supportUris: string[];
};

const deferred = () => {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve };
};

/**
 * Holds organization responses for tokens with the given prefix until `release`
 * is called. Requests for other tokens are answered immediately.
 */
const holdOrganizationsResponse = async (
  page: Page,
  heldTokenPrefix: string,
  heldOrganization: Organization,
  otherOrganization: Organization,
) => {
  const started = deferred();
  const release = deferred();
  const finished = deferred();

  await page.route(organizationsUrl, async (route) => {
    const requestToken = (route.request().postDataJSON() as { token: string }).token;
    const isHeld = requestToken.startsWith(heldTokenPrefix);
    if (isHeld) {
      started.resolve();
      await release.promise;
    }
    try {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          organizationsResponse([isHeld ? heldOrganization : otherOrganization]),
        ),
      });
    } catch {
      // The app may already have aborted the intercepted request.
    } finally {
      if (isHeld) {
        finished.resolve();
      }
    }
  });

  return { started: started.promise, release: release.resolve, finished: finished.promise };
};

/** Resolves when the browser receives organizations for a token with the prefix. */
const waitForOrganizationsResponse = (page: Page, tokenPrefix: string) =>
  page.waitForResponse((response) => {
    if (!response.url().endsWith("/eudi-hub/organizations")) {
      return false;
    }
    const token = (response.request().postDataJSON() as { token?: string }).token;
    return token?.startsWith(tokenPrefix) ?? false;
  });

/** Restricts to the organization-loader debounce window; fails fast on a request. */
const organizationsRequestWithin = (page: Page, timeout = 500) =>
  page
    .waitForRequest((request) => request.url().endsWith("/eudi-hub/organizations"), { timeout })
    .then(() => true)
    .catch(() => false);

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

  test("ignores malformed tokens and clears loaded organizations when they replace a valid token", async ({
    page,
  }) => {
    const submit = page.getByTestId("eudiHubAccessCertificate-save");
    const token = page.getByTestId("eudiHubToken");
    const organization = page.getByTestId("eudiHubOrganizationId");

    for (const value of ["not-a-jwt", "header.payload", "header.payload."]) {
      await token.fill(value);
      await expect(submit).toBeDisabled();
    }
    expect(
      await organizationsRequestWithin(page),
      "malformed tokens must not request organizations",
    ).toBe(false);

    await token.fill(portalToken("valid-before-invalid"));
    await expect(organization).toContainText("Stub Org");
    await expect(submit).toBeEnabled();

    const invalidRequest = organizationsRequestWithin(page);
    await token.fill("not-a-jwt");
    await expect(organization).toHaveValue("");
    await expect(submit).toBeDisabled();
    expect(await invalidRequest, "an invalid replacement must not request organizations").toBe(
      false,
    );
  });

  test("strips Bearer prefixes case-insensitively before sending the portal token to both endpoints", async ({
    page,
  }) => {
    let organizationsToken: string | undefined;
    let certificateToken: string | undefined;

    await page.route(organizationsUrl, async (route) => {
      organizationsToken = (route.request().postDataJSON() as { token: string }).token;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(organizationsResponse(testOrganizations)),
      });
    });
    await page.route(certificateUrl, async (route) => {
      certificateToken = (route.request().postDataJSON() as { token: string }).token;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          accessCertificate: "dGVzdC1jZXJ0aWZpY2F0ZQ==",
          name: "Bearer Certificate",
        }),
      });
    });

    const tokenInput = page.getByTestId("eudiHubToken");
    const organization = page.getByTestId("eudiHubOrganizationId");
    const submit = page.getByTestId("eudiHubAccessCertificate-save");
    const certificate = page.getByTestId("eudiHubAccessCertificate");
    const reset = page.getByTestId("eudiHubAccessCertificate-reset");

    for (const prefix of ["Bearer ", "bearer ", "BEARER "]) {
      const token = portalToken(`bearer-${prefix.trim()}`);
      organizationsToken = undefined;
      certificateToken = undefined;

      await tokenInput.fill(`${prefix}${token}`);
      await expect(organization).toContainText("Alpha Organization");
      await submit.click();
      await expect(certificate).toBeVisible();

      expect(organizationsToken, `${prefix.trim()} organizations token`).toBe(token);
      expect(certificateToken, `${prefix.trim()} certificate token`).toBe(token);

      await reset.click();
      await expect(certificate).toHaveCount(0);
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

  test("aborts an organization request made stale by changing the portal token", async ({
    page,
  }) => {
    const gated = await holdOrganizationsResponse(
      page,
      "stale-old-",
      {
        id: "old-organization",
        name: "Old Organization",
        environments: ["sandbox"],
        supportUris: ["https://current.example.test"],
      },
      {
        id: "current-organization",
        name: "Current Organization",
        environments: ["sandbox"],
        supportUris: ["https://current.example.test"],
      },
    );

    const token = page.getByTestId("eudiHubToken");
    await token.fill(portalToken("stale-old"));
    await gated.started;

    const aborted = page.waitForEvent("requestfailed", (request) => {
      if (!request.url().endsWith("/eudi-hub/organizations")) {
        return false;
      }
      const requestToken = (request.postDataJSON() as { token?: string }).token;
      return requestToken?.startsWith("stale-old-") ?? false;
    });
    await token.fill(portalToken("stale-current"));
    expect((await aborted).failure()?.errorText).toMatch(/ABORTED/i);

    await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Current Organization");
    await expect(page.getByTestId("eudiHubOrganizationId")).not.toContainText("Old Organization");

    gated.release();
    await gated.finished;
  });

  test("disables issuance immediately when replacing an already-loaded token", async ({ page }) => {
    const gated = await holdOrganizationsResponse(
      page,
      "replace-new-",
      {
        id: "new-organization",
        name: "New Organization",
        environments: ["sandbox"],
        supportUris: ["https://new.example.test"],
      },
      {
        id: "old-organization",
        name: "Old Organization",
        environments: ["sandbox"],
        supportUris: ["https://new.example.test"],
      },
    );

    const token = page.getByTestId("eudiHubToken");
    const submit = page.getByTestId("eudiHubAccessCertificate-save");
    const organization = page.getByTestId("eudiHubOrganizationId");

    await token.fill(portalToken("replace-old"));
    await expect(organization).toContainText("Old Organization");
    await expect(submit).toBeEnabled();

    await token.fill(portalToken("replace-new"));
    await expect(submit).toBeDisabled();
    await gated.started;
    await expect(submit).toBeDisabled();
    await expect(organization).toHaveValue("");

    gated.release();
    await gated.finished;
    await expect(organization).toContainText("New Organization");
    await expect(submit).toBeEnabled();
  });

  test("updates organization-specific choices and keeps a single environment visible", async ({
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
    await expect(page.getByTestId("eudiHubEnvironment")).toBeVisible();
    await expect(page.getByTestId("eudiHubEnvironment")).toHaveValue("sandbox");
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

  test("shows the certificate returned by a successful request", async ({ page, request }) => {
    await page.getByTestId("eudiHubToken").fill(portalToken("create"));
    await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Stub Org");
    await page.getByTestId("eudiHubName").fill("Playwright Issued Certificate");
    await page.getByTestId("eudiHubAccessCertificate-save").click();

    const certificate = page.getByTestId("eudiHubAccessCertificate");
    await expect(certificate).toBeVisible();
    await expect(certificate).not.toHaveValue("");
    await expect(page.getByTestId("eudiHubName")).toHaveValue("Playwright Issued Certificate");
    expect(await getStoredAccessCertificate(request)).toBe(await certificate.inputValue());
  });

  test("shows the existing certificate reused after a duplicate response", async ({
    page,
    request,
  }) => {
    await page.getByTestId("eudiHubToken").fill(portalToken("duplicate"));
    await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Stub Org");
    await page.getByTestId("eudiHubName").fill("Requested Certificate Name");
    await page.getByTestId("eudiHubAccessCertificate-save").click();

    const certificate = page.getByTestId("eudiHubAccessCertificate");
    await expect(certificate).toBeVisible();
    await expect(certificate).not.toHaveValue("");
    await expect(page.getByTestId("eudiHubName")).toHaveValue("Existing Stub Certificate");
    expect(await getStoredAccessCertificate(request)).toBe(await certificate.inputValue());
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

      const retryOrganizations = waitForOrganizationsResponse(page, "create-");
      await page.getByTestId("eudiHubToken").fill(portalToken("create"));
      await retryOrganizations;
      await expect(page.getByTestId("eudiHubAccessCertificate-save")).toBeEnabled();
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

    let releaseCertificate!: () => void;
    let resolveCertificateStarted!: () => void;
    const certificateGate = new Promise<void>((resolve) => {
      releaseCertificate = resolve;
    });
    const certificateStarted = new Promise<void>((resolve) => {
      resolveCertificateStarted = resolve;
    });
    await page.route(certificateUrl, async (route) => {
      resolveCertificateStarted();
      await certificateGate;
      await route.continue();
    });

    await page.getByTestId("eudiHubToken").fill(portalToken("create"));
    await expect(page.getByTestId("eudiHubOrganizationId")).toContainText("Reset Organization");
    await page.getByTestId("eudiHubName").fill("Reset Test Certificate");
    await page.getByTestId("eudiHubAccessCertificate-save").click();

    await certificateStarted;
    for (const testId of [
      "eudiHubToken",
      "eudiHubOrganizationId",
      "eudiHubEnvironment",
      "eudiHubSupportUri",
      "eudiHubName",
      "eudiHubOrganizationsRefresh",
      "eudiHubAccessCertificate-reset",
      "eudiHubAccessCertificate-save",
    ]) {
      await expect(
        page.getByTestId(testId),
        `${testId} is disabled while requesting`,
      ).toBeDisabled();
    }

    releaseCertificate();
    await expect(page.getByTestId("eudiHubAccessCertificate")).toBeVisible();
    await expect(page.getByTestId("eudiHubToken")).toBeDisabled();
    await expect(page.getByTestId("eudiHubToken")).toHaveValue("");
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
