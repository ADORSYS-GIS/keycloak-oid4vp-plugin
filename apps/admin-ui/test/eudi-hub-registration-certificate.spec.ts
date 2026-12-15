import { expect, test, type Page } from "@playwright/test";
import {
  ensureOid4vcClientScope,
  getStoredIssuerInfoRegistrationCertificate,
  getStoredRegistrationCertificate,
  openEudiHubPage,
  portalToken,
  selectAdminTheme,
} from "./support";

const targetsUrl = "**/admin/realms/test/eudi-hub/registration-certificate/targets";
const certificateUrl = "**/admin/realms/test/eudi-hub/registration-certificate";

const identityCredentialType = "https://credentials.example.com/identity_credential";
const alternateCredentialType = "https://example.com/vct-alt";
const pidCredentialType = "urn:eudi:pid:de:1";
const issuanceScopeName = "eudi-hub-ui-issuance";
const issuanceCredentialType = "https://credentials.example.test/ui-issuance";

const decodeJwtPayload = (jwt: string) => {
  const encodedPayload = jwt.split(".")[1];
  return JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8")) as {
    jti?: string;
  };
};

const openRegistrationTab = async (page: Page) => {
  await page.getByRole("tab", { name: "Registration certificates" }).click();
  await expect(page.getByTestId("eudiHubRegistrationToken")).toBeVisible();
};

test.describe("EUDI Hub registration-certificate retrieval", () => {
  test.beforeEach(async ({ page, request }) => {
    await selectAdminTheme(request);
    await ensureOid4vcClientScope(request, "test", issuanceScopeName, issuanceCredentialType);
    await openEudiHubPage(page);
  });

  test("loads detected target credentials and makes the presentation request ready", async ({
    page,
  }) => {
    await openRegistrationTab(page);

    const submit = page.getByTestId("eudiHubRegistrationCertificate-save");
    await expect(submit).toBeDisabled();
    await expect(page.getByTestId("eudiHubRegistrationKind")).toHaveValue("presentation");
    await expect(page.getByTestId("eudiHubRegistrationTarget")).toHaveValue("global");
    await expect(page.locator("#eudiHubRegistrationCredentialType-0")).toHaveValue(
      identityCredentialType,
    );
    await expect(page.locator("#eudiHubRegistrationCredentialType-1")).toHaveValue(
      alternateCredentialType,
    );
    await expect(page.locator("#eudiHubRegistrationCredentialType-2")).toHaveValue(
      pidCredentialType,
    );
    await expect(page.locator("#eudiHubRegistrationClaims-0")).toHaveValue("sub\nusername");

    await page.getByTestId("eudiHubRegistrationToken").fill(portalToken("registration-ready"));
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
    await expect(page.getByTestId("eudiHubRegistrationEnvironment")).toBeVisible();
    await expect(page.getByTestId("eudiHubRegistrationEnvironment")).toHaveValue("sandbox");
    await expect(page.getByTestId("eudiHubRegistrationSupportUri")).toHaveCount(0);
    await expect(page.getByTestId("eudiHubRegistrationInfoUri")).toHaveValue(
      "https://support.example.test/info",
    );
    await expect(page.getByTestId("eudiHubRegistrationPrivacyPolicy")).toHaveValue(
      "https://support.example.test/privacy",
    );
    await expect(page.getByTestId("eudiHubRegistrationIdentifier")).toHaveValue("0");
    await expect(page.getByTestId("eudiHubRegistrationServiceDescription")).toHaveValue("0");
    await expect(page.locator("#eudiHubRegistrationPurposeDe")).toHaveValue("Stub-Dienst");
    await expect(page.locator("#eudiHubRegistrationPurposeEn")).toHaveValue("Stub Service");
    await expect(page.getByTestId("eudiHubRegistrationName")).toHaveValue(
      /^Registration Certificate /,
    );
    await expect(submit).toBeEnabled();
  });

  test("updates target credentials and hides presentation-only fields for issuance", async ({
    page,
  }) => {
    await openRegistrationTab(page);

    await page.getByTestId("eudiHubRegistrationToken").fill(portalToken("registration-targets"));
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");

    await page.getByTestId("eudiHubRegistrationTarget").selectOption("stb-issuance");
    await expect(page.locator("#eudiHubRegistrationCredentialType-0")).toHaveValue(
      pidCredentialType,
    );
    await expect(page.locator("#eudiHubRegistrationCredentialType-1")).toHaveCount(0);
    await expect(page.locator("#eudiHubRegistrationClaims-0")).toHaveValue(
      "given_name\nfamily_name\nbirth_date",
    );

    await page.getByTestId("eudiHubRegistrationKind").selectOption("issuance");
    await expect(page.getByTestId("eudiHubRegistrationTarget")).toBeDisabled();
    await expect(page.getByTestId("eudiHubRegistrationTarget")).toHaveValue("issuer");
    await expect(page.locator("#eudiHubRegistrationCredentialType-0")).toHaveValue(
      issuanceCredentialType,
    );
    await expect(page.locator("#eudiHubRegistrationClaims-0")).toHaveCount(0);
    await expect(page.locator("#eudiHubRegistrationPurposeDe")).toHaveCount(0);
    await expect(page.locator("#eudiHubRegistrationPurposeEn")).toHaveCount(0);
    await expect(page.getByTestId("eudiHubRegistrationPrivacyPolicy")).toHaveCount(0);
    await expect(page.getByTestId("eudiHubRegistrationCertificate-save")).toBeEnabled();
  });

  test("sends a normalized token and complete presentation request to the backend", async ({
    page,
    request,
  }) => {
    let submitted: Record<string, unknown> | undefined;
    await page.route(certificateUrl, async (route) => {
      submitted = route.request().postDataJSON() as Record<string, unknown>;
      await route.continue();
    });

    await openRegistrationTab(page);
    const token = portalToken("organizations-options");
    await page.getByTestId("eudiHubRegistrationToken").fill(`Bearer ${token}`);
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");

    await page.getByTestId("eudiHubRegistrationEnvironment").selectOption("live");
    await page
      .getByTestId("eudiHubRegistrationSupportUri")
      .selectOption("https://support-alt.example.test");
    await page
      .getByTestId("eudiHubRegistrationInfoUri")
      .selectOption("https://support.example.test/info-alt");
    await page
      .getByTestId("eudiHubRegistrationPrivacyPolicy")
      .selectOption("https://support.example.test/privacy-alt");
    await page.getByTestId("eudiHubRegistrationIdentifier").selectOption("1");
    await page.getByTestId("eudiHubRegistrationServiceDescription").selectOption("1");
    await page.locator("#eudiHubRegistrationPurposeDe").fill("Zweck DE");
    await page.locator("#eudiHubRegistrationPurposeEn").fill("Purpose EN");
    await page.locator("#eudiHubRegistrationClaims-0").fill("sub\npreferred_username");
    await page.getByTestId("eudiHubRegistrationName").fill("Playwright Registration Certificate");
    await page.getByTestId("eudiHubRegistrationCertificate-save").click();

    const result = page.getByTestId("eudiHubRegistrationResult");
    await expect(result).toBeVisible();
    await expect(result).not.toHaveValue("");
    await expect(
      page.getByText("The registration certificate was requested and configured."),
    ).toBeVisible();
    await expect(page.getByTestId("eudiHubRegistrationToken")).toHaveValue("");
    await expect(page.getByTestId("eudiHubRegistrationToken")).toBeDisabled();
    expect(await getStoredRegistrationCertificate(request)).toBe(await result.inputValue());

    expect(submitted).toMatchObject({
      token,
      organizationId: "stub-organization",
      environment: "live",
      type: "presentation",
      targetId: "global",
      name: "Playwright Registration Certificate",
      supportUri: "https://support-alt.example.test",
      infoUri: "https://support.example.test/info-alt",
      privacyPolicy: "https://support.example.test/privacy-alt",
      identifier: { type: "urn:example:vat", value: "STUB-VAT-2" },
      serviceDescription: [
        { lang: "de", content: "Stub Ersatzdienst" },
        { lang: "en", content: "Stub alternate service" },
      ],
      purpose: [
        { lang: "de", content: "Zweck DE" },
        { lang: "en", content: "Purpose EN" },
      ],
      credentials: [
        {
          format: "dc+sd-jwt",
          type: identityCredentialType,
          claims: [{ path: ["sub"] }, { path: ["preferred_username"] }],
        },
        {
          format: "dc+sd-jwt",
          type: alternateCredentialType,
          claims: [{ path: ["sub"] }, { path: ["username"] }],
        },
        {
          format: "dc+sd-jwt",
          type: pidCredentialType,
          claims: [{ path: ["given_name"] }, { path: ["family_name"] }, { path: ["birth_date"] }],
        },
      ],
    });
  });

  test("sends only issuance metadata and persists the certificate in issuer_info", async ({
    page,
    request,
  }) => {
    let submitted: Record<string, unknown> | undefined;
    await page.route(certificateUrl, async (route) => {
      submitted = route.request().postDataJSON() as Record<string, unknown>;
      await route.continue();
    });

    await openRegistrationTab(page);
    const token = portalToken("registration-issuance-create");
    await page.getByTestId("eudiHubRegistrationToken").fill(token);
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
    await page.getByTestId("eudiHubRegistrationKind").selectOption("issuance");
    await expect(page.getByTestId("eudiHubRegistrationTarget")).toHaveValue("issuer");
    await expect(page.locator("#eudiHubRegistrationCredentialType-0")).toHaveValue(
      issuanceCredentialType,
    );
    await page.getByTestId("eudiHubRegistrationName").fill("Issuance Playwright Certificate");
    await page.getByTestId("eudiHubRegistrationCertificate-save").click();

    const result = page.getByTestId("eudiHubRegistrationResult");
    await expect(result).toBeVisible();
    await expect(result).not.toHaveValue("");
    await expect(
      page.getByText("The registration certificate was requested and configured."),
    ).toBeVisible();
    expect(await getStoredIssuerInfoRegistrationCertificate(request)).toBe(
      await result.inputValue(),
    );

    expect(submitted).toMatchObject({
      token,
      organizationId: "stub-organization",
      environment: "sandbox",
      type: "issuance",
      targetId: "issuer",
      name: "Issuance Playwright Certificate",
      supportUri: "https://support.example.test",
      infoUri: "https://support.example.test/info",
      identifier: { type: "urn:example:lei", value: "STUB-LEI-1" },
      serviceDescription: [
        { lang: "de", content: "Stub-Dienst" },
        { lang: "en", content: "Stub Service" },
      ],
      credentials: [
        {
          format: "dc+sd-jwt",
          type: issuanceCredentialType,
        },
        {
          format: "dc+sd-jwt",
          type: "oid4vc_natural_person",
        },
      ],
    });
    expect(submitted).not.toHaveProperty("purpose");
    expect(submitted).not.toHaveProperty("privacyPolicy");
    for (const credential of submitted?.credentials as Array<Record<string, unknown>>) {
      expect(credential).not.toHaveProperty("claims");
    }
  });

  test("edits credentials with nested mDoc claims and validates credential types", async ({
    page,
    request,
  }) => {
    let submitted: Record<string, unknown> | undefined;
    await page.route(certificateUrl, async (route) => {
      submitted = route.request().postDataJSON() as Record<string, unknown>;
      await route.continue();
    });

    await openRegistrationTab(page);
    const submit = page.getByTestId("eudiHubRegistrationCertificate-save");
    await page
      .getByTestId("eudiHubRegistrationToken")
      .fill(portalToken("registration-credential-editor"));
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
    await expect(page.locator("#eudiHubRegistrationCredentialType-0")).toHaveValue(
      identityCredentialType,
    );

    for (let remaining = 3; remaining > 0; remaining -= 1) {
      await page.getByRole("button", { name: "Remove" }).first().click();
      await expect(page.locator('[id^="eudiHubRegistrationCredentialType-"]')).toHaveCount(
        remaining - 1,
      );
    }
    await expect(
      page.getByText(
        "No credential types were detected. Add the credentials this certificate should cover.",
      ),
    ).toBeVisible();
    await expect(submit).toBeDisabled();

    await page.getByRole("button", { name: "Add credential" }).click();
    await expect(page.locator("#eudiHubRegistrationCredentialType-0")).toHaveValue("");
    await expect(submit).toBeDisabled();

    await page.locator("#eudiHubRegistrationCredentialFormat-0").selectOption("mso_mdoc");
    await page.locator("#eudiHubRegistrationCredentialType-0").fill("eu.europa.ec.eudi.pid.1");
    await page
      .locator("#eudiHubRegistrationClaims-0")
      .fill("eu.europa.ec.eudi.pid.1, given_name\neu.europa.ec.eudi.pid.1, family_name");
    await expect(submit).toBeEnabled();

    await page.getByRole("button", { name: "Add credential" }).click();
    await expect(page.locator("#eudiHubRegistrationCredentialType-1")).toHaveValue("");
    await page
      .locator("#eudiHubRegistrationCredentialType-1")
      .fill("https://credentials.example.test/removed");
    await page.locator("#eudiHubRegistrationClaims-1").fill("removed_claim");
    await page.getByRole("button", { name: "Remove" }).last().click();
    await expect(page.locator("#eudiHubRegistrationCredentialType-1")).toHaveCount(0);
    await expect(page.locator("#eudiHubRegistrationCredentialType-0")).toHaveValue(
      "eu.europa.ec.eudi.pid.1",
    );
    await expect(submit).toBeEnabled();

    await page.getByTestId("eudiHubRegistrationName").fill("Credential Editor Certificate");
    await submit.click();

    const result = page.getByTestId("eudiHubRegistrationResult");
    await expect(result).toBeVisible();
    await expect(result).not.toHaveValue("");
    expect(await getStoredRegistrationCertificate(request)).toBe(await result.inputValue());
    expect(submitted?.credentials).toEqual([
      {
        format: "mso_mdoc",
        type: "eu.europa.ec.eudi.pid.1",
        claims: [
          { path: ["eu.europa.ec.eudi.pid.1", "given_name"] },
          { path: ["eu.europa.ec.eudi.pid.1", "family_name"] },
        ],
      },
    ]);
  });

  test("reuses an existing backend certificate and stores the reused JWT", async ({
    page,
    request,
  }) => {
    await openRegistrationTab(page);
    await page.getByTestId("eudiHubRegistrationToken").fill(portalToken("registration-reuse"));
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
    await page.getByRole("button", { name: "Remove" }).last().click();
    await page.getByRole("button", { name: "Remove" }).last().click();
    await expect(page.locator("#eudiHubRegistrationCredentialType-0")).toHaveValue(
      identityCredentialType,
    );
    await expect(page.locator("#eudiHubRegistrationCredentialType-1")).toHaveCount(0);
    await page.getByTestId("eudiHubRegistrationName").fill("Requested Certificate Name");
    await page.getByTestId("eudiHubRegistrationCertificate-save").click();

    const result = page.getByTestId("eudiHubRegistrationResult");
    await expect(result).toBeVisible();
    const jwt = await result.inputValue();
    expect(decodeJwtPayload(jwt).jti).toBe("existing-registration-certificate");
    await expect(page.getByTestId("eudiHubRegistrationName")).toHaveValue(
      "Existing Stub Registration Certificate",
    );
    await expect(
      page.getByText("An existing valid certificate was reused; no new certificate was requested."),
    ).toBeVisible();
    await expect(
      page.getByText("An existing registration certificate was reused and configured."),
    ).toBeVisible();
    expect(await getStoredRegistrationCertificate(request)).toBe(jwt);
  });

  for (const scenario of ["registration-revoked", "registration-expired"]) {
    test(`creates and stores a new certificate when the existing one is ${scenario.split("-").at(-1)}`, async ({
      page,
      request,
    }) => {
      await openRegistrationTab(page);
      await page.getByTestId("eudiHubRegistrationToken").fill(portalToken(scenario));
      await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
      await page
        .getByTestId("eudiHubRegistrationName")
        .fill("Replacement Registration Certificate");
      await page.getByTestId("eudiHubRegistrationCertificate-save").click();

      const result = page.getByTestId("eudiHubRegistrationResult");
      await expect(result).toBeVisible();
      const jwt = await result.inputValue();
      expect(decodeJwtPayload(jwt).jti).toBe("created-registration-certificate");
      await expect(page.getByTestId("eudiHubRegistrationName")).toHaveValue(
        "Replacement Registration Certificate",
      );
      await expect(page.getByText(/An existing valid certificate was reused/)).toHaveCount(0);
      await expect(
        page.getByText("The registration certificate was requested and configured."),
      ).toBeVisible();
      expect(await getStoredRegistrationCertificate(request)).toBe(jwt);
    });
  }

  test("creates a new certificate when an existing valid one targets a different credential request", async ({
    page,
    request,
  }) => {
    await openRegistrationTab(page);
    await page
      .getByTestId("eudiHubRegistrationToken")
      .fill(portalToken("registration-mismatched-certificate"));
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
    await page.getByTestId("eudiHubRegistrationName").fill("Target Mismatch Certificate");
    await page.getByTestId("eudiHubRegistrationCertificate-save").click();

    const result = page.getByTestId("eudiHubRegistrationResult");
    await expect(result).toBeVisible();
    const jwt = await result.inputValue();
    expect(decodeJwtPayload(jwt).jti).toBe("created-registration-certificate");
    await expect(page.getByTestId("eudiHubRegistrationName")).toHaveValue(
      "Target Mismatch Certificate",
    );
    await expect(page.getByText(/An existing valid certificate was reused/)).toHaveCount(0);
    await expect(
      page.getByText("The registration certificate was requested and configured."),
    ).toBeVisible();
    expect(await getStoredRegistrationCertificate(request)).toBe(jwt);
  });

  test("shows a target error and recovers against the real backend when refreshed", async ({
    page,
  }) => {
    let attempts = 0;
    await page.route(targetsUrl, async (route) => {
      attempts += 1;
      if (attempts === 1) {
        await route.fulfill({
          status: 503,
          contentType: "application/json",
          body: JSON.stringify({ error_description: "Temporary Hub outage" }),
        });
        return;
      }
      await route.continue();
    });

    await openRegistrationTab(page);
    await expect(
      page.getByText(/Could not detect registration targets:.*Temporary Hub outage/),
    ).toBeVisible();
    await page.getByRole("button", { name: "Refresh targets" }).click();

    await expect(page.getByTestId("eudiHubRegistrationTarget")).toHaveValue("global");
    await expect(page.locator("#eudiHubRegistrationCredentialType-0")).toHaveValue(
      identityCredentialType,
    );
    await page.getByTestId("eudiHubRegistrationToken").fill(portalToken("registration-recovered"));
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
    await expect(page.getByTestId("eudiHubRegistrationCertificate-save")).toBeEnabled();
    expect(attempts).toBe(2);
  });

  for (const scenario of [
    { name: "4xx", status: 400, description: "Stub Hub rejected request" },
    { name: "5xx", status: 503, description: "Stub Hub unavailable" },
  ]) {
    test(`shows ${scenario.name} registration errors and retries against the backend`, async ({
      page,
    }) => {
      let attempts = 0;
      await page.route(certificateUrl, async (route) => {
        attempts += 1;
        if (attempts === 1) {
          await route.fulfill({
            status: scenario.status,
            contentType: "application/json",
            body: JSON.stringify({ error_description: scenario.description }),
          });
          return;
        }
        await route.continue();
      });

      await openRegistrationTab(page);
      await page
        .getByTestId("eudiHubRegistrationToken")
        .fill(portalToken("registration-error-retry"));
      await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
      const submit = page.getByTestId("eudiHubRegistrationCertificate-save");
      await submit.click();

      await expect(
        page.getByText(
          new RegExp(`Could not request the registration certificate:.*${scenario.description}`),
        ),
      ).toBeVisible();
      await expect(submit).toBeEnabled();
      await expect(page.getByTestId("eudiHubRegistrationResult")).toHaveCount(0);

      await submit.click();
      await expect(page.getByTestId("eudiHubRegistrationResult")).not.toHaveValue("");
      expect(attempts).toBe(2);
    });
  }

  test("disables the form while requesting and Reset restores a fresh form", async ({ page }) => {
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

    await openRegistrationTab(page);
    await page.getByTestId("eudiHubRegistrationToken").fill(portalToken("registration-reset"));
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
    await page.getByTestId("eudiHubRegistrationName").fill("In Flight Registration Certificate");
    await page.getByTestId("eudiHubRegistrationCertificate-save").click();
    await certificateStarted;

    for (const testId of [
      "eudiHubRegistrationToken",
      "eudiHubRegistrationOrganizationId",
      "eudiHubRegistrationEnvironment",
      "eudiHubRegistrationKind",
      "eudiHubRegistrationTarget",
      "eudiHubRegistrationIdentifier",
      "eudiHubRegistrationServiceDescription",
      "eudiHubRegistrationPrivacyPolicy",
      "eudiHubRegistrationInfoUri",
      "eudiHubRegistrationName",
      "eudiHubRegistrationCertificate-reset",
      "eudiHubRegistrationCertificate-save",
    ]) {
      await expect(
        page.getByTestId(testId),
        `${testId} is disabled while requesting`,
      ).toBeDisabled();
    }
    for (const selector of [
      "#eudiHubRegistrationCredentialFormat-0",
      "#eudiHubRegistrationCredentialType-0",
      "#eudiHubRegistrationClaims-0",
      "#eudiHubRegistrationPurposeDe",
      "#eudiHubRegistrationPurposeEn",
    ]) {
      await expect(
        page.locator(selector),
        `${selector} is disabled while requesting`,
      ).toBeDisabled();
    }
    await expect(page.getByRole("button", { name: "Refresh targets" })).toBeDisabled();
    await expect(page.getByRole("button", { name: "Add credential" })).toBeDisabled();
    await expect(page.getByRole("button", { name: "Remove" }).first()).toBeDisabled();

    releaseCertificate();
    const result = page.getByTestId("eudiHubRegistrationResult");
    await expect(result).toBeVisible();
    await expect(result).not.toHaveValue("");
    await expect(page.getByTestId("eudiHubRegistrationToken")).toBeDisabled();
    await expect(page.getByTestId("eudiHubRegistrationToken")).toHaveValue("");
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toBeDisabled();
    await expect(page.getByTestId("eudiHubRegistrationEnvironment")).toBeDisabled();
    await expect(page.getByTestId("eudiHubRegistrationKind")).toBeDisabled();
    await expect(page.getByTestId("eudiHubRegistrationTarget")).toBeDisabled();
    await expect(page.getByTestId("eudiHubRegistrationName")).toBeDisabled();

    await page.getByTestId("eudiHubRegistrationCertificate-reset").click();
    await expect(result).toHaveCount(0);
    await expect(page.getByTestId("eudiHubRegistrationToken")).toHaveValue("");
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toHaveValue("");
    await expect(page.getByTestId("eudiHubRegistrationKind")).toHaveValue("presentation");
    await expect(page.getByTestId("eudiHubRegistrationTarget")).toHaveValue("global");
    await expect(page.locator("#eudiHubRegistrationCredentialType-0")).toHaveValue(
      identityCredentialType,
    );
    await expect(page.getByTestId("eudiHubRegistrationName")).toHaveValue(
      /^Registration Certificate /,
    );
    await expect(page.getByTestId("eudiHubRegistrationToken")).toBeEnabled();
    await expect(page.getByTestId("eudiHubRegistrationName")).toBeEnabled();
    await expect(page.getByTestId("eudiHubRegistrationCertificate-save")).toBeDisabled();
  });

  for (const [scenario, responseBody] of [
    ["empty body", ""],
    ["malformed JSON", "not-json"],
    ["missing certificate", JSON.stringify({ name: "Missing certificate" })],
  ]) {
    test(`surfaces a successful registration response with ${scenario} as an error`, async ({
      page,
    }) => {
      await page.route(certificateUrl, (route) =>
        route.fulfill({ status: 200, contentType: "application/json", body: responseBody }),
      );

      await openRegistrationTab(page);
      await page
        .getByTestId("eudiHubRegistrationToken")
        .fill(portalToken("registration-malformed"));
      await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
      const submit = page.getByTestId("eudiHubRegistrationCertificate-save");
      await submit.click();

      await expect(page.getByText(/Could not request the registration certificate:/)).toBeVisible();
      await expect(page.getByTestId("eudiHubRegistrationResult")).toHaveCount(0);
      await expect(submit).toBeEnabled();
    });
  }

  test("exposes accessible names for the registration form controls and result", async ({
    page,
  }) => {
    await openRegistrationTab(page);
    await expect(page.getByRole("textbox", { name: "Portal access token" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Organization" })).toBeVisible();
    await page.getByTestId("eudiHubRegistrationToken").fill(portalToken("organizations-options"));
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");

    await expect(page.getByRole("combobox", { name: "Environment" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Certificate target" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Authentication target" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Credential format" }).first()).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Credential type" }).first()).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Attributes" }).first()).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Organization identifier" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Service description" })).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Purpose (German)" })).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Purpose (English)" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Privacy policy URI" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Support URI" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Info URI" })).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Certificate name" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Add credential" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Remove" }).first()).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Request registration certificate" }),
    ).toBeVisible();
    await expect(page.getByRole("button", { name: "Reset" })).toBeVisible();

    const requestButton = page.getByRole("button", { name: "Request registration certificate" });
    await requestButton.focus();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("textbox", { name: "Registration certificate" })).not.toHaveValue(
      "",
    );
  });

  test("reuses a newly created presentation certificate on a repeated backend request", async ({
    page,
    request,
  }) => {
    await openRegistrationTab(page);
    const token = portalToken("registration-idempotent");
    const tokenInput = page.getByTestId("eudiHubRegistrationToken");
    const result = page.getByTestId("eudiHubRegistrationResult");
    const submit = page.getByTestId("eudiHubRegistrationCertificate-save");

    await tokenInput.fill(token);
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
    await page.getByTestId("eudiHubRegistrationName").fill("Idempotent Playwright Certificate");
    await submit.click();

    await expect(result).toBeVisible();
    await expect(result).not.toHaveValue("");
    await expect(
      page.getByText("The registration certificate was requested and configured."),
    ).toBeVisible();
    expect(await getStoredRegistrationCertificate(request)).toBe(await result.inputValue());

    await page.getByTestId("eudiHubRegistrationCertificate-reset").click();
    await expect(result).toHaveCount(0);
    await tokenInput.fill(token);
    await expect(page.getByTestId("eudiHubRegistrationOrganizationId")).toContainText("Stub Org");
    await expect(submit).toBeEnabled();
    await submit.click();

    await expect(result).toBeVisible();
    await expect(result).not.toHaveValue("");
    await expect(
      page.getByText("An existing valid certificate was reused; no new certificate was requested."),
    ).toBeVisible();
    await expect(
      page.getByText("An existing registration certificate was reused and configured."),
    ).toBeVisible();
    await expect(page.getByTestId("eudiHubRegistrationName")).toHaveValue(
      "Idempotent Playwright Certificate",
    );
    expect(await getStoredRegistrationCertificate(request)).toBe(await result.inputValue());
  });
});
