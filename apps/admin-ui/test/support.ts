import type { APIRequestContext, Page } from "@playwright/test";

export const keycloakUrl = process.env.KEYCLOAK_BASE_URL ?? "http://127.0.0.1:18081";

const adminToken = async (request: APIRequestContext) => {
  const response = await request.post(
    `${keycloakUrl}/realms/master/protocol/openid-connect/token`,
    {
      form: {
        grant_type: "password",
        client_id: "admin-cli",
        username: process.env.KEYCLOAK_ADMIN_USERNAME ?? "admin",
        password: process.env.KEYCLOAK_ADMIN_PASSWORD ?? "admin",
      },
    },
  );
  if (!response.ok()) {
    throw new Error(`Could not authenticate the test admin: ${response.status()}`);
  }
  return ((await response.json()) as { access_token: string }).access_token;
};

const setAdminTheme = async (request: APIRequestContext, realm: string, adminTheme: string) => {
  const token = await adminToken(request);
  const headers = { Authorization: `Bearer ${token}` };
  const response = await request.get(`${keycloakUrl}/admin/realms/${realm}`, { headers });
  if (!response.ok()) {
    throw new Error(`Could not read realm ${realm}: ${response.status()}`);
  }

  const masterRealm = (await response.json()) as Record<string, unknown>;
  masterRealm.adminTheme = adminTheme;
  const update = await request.put(`${keycloakUrl}/admin/realms/${realm}`, {
    headers,
    data: masterRealm,
  });
  if (!update.ok()) {
    throw new Error(`Could not select the plugin admin theme: ${update.status()}`);
  }
};

/** Selects the packaged plugin admin theme on master, as in the Keycloak setup. */
export const selectAdminTheme = (request: APIRequestContext) =>
  setAdminTheme(request, "master", "keycloak.v2+oid4vp");

export const selectRealmAdminTheme = (request: APIRequestContext, realm: string) =>
  setAdminTheme(request, realm, "keycloak.v2+oid4vp");

/** Selects the stock admin theme to verify the plugin theme is required. */
export const selectDefaultAdminTheme = (request: APIRequestContext) =>
  setAdminTheme(request, "master", "keycloak.v2");

export type TestRealmUser = { id: string; username: string; password: string };

export const createRealmUser = async (
  request: APIRequestContext,
  realm: string,
  roles: string[],
): Promise<TestRealmUser> => {
  const token = await adminToken(request);
  const headers = { Authorization: `Bearer ${token}` };
  const username = `eudi-hub-ui-${crypto.randomUUID()}`;
  const password = crypto.randomUUID();
  const created = await request.post(`${keycloakUrl}/admin/realms/${realm}/users`, {
    headers,
    data: {
      username,
      enabled: true,
      email: `${username}@example.test`,
      firstName: "EUDI",
      lastName: "Hub Test",
      emailVerified: true,
    },
  });
  if (!created.ok()) {
    throw new Error(`Could not create the test user: ${created.status()}`);
  }
  const userId = new URL(created.headers().location).pathname.split("/").at(-1)!;

  const setPassword = await request.put(
    `${keycloakUrl}/admin/realms/${realm}/users/${userId}/reset-password`,
    {
      headers,
      data: { type: "password", value: password, temporary: false },
    },
  );
  if (!setPassword.ok()) {
    throw new Error(`Could not set the test user's password: ${setPassword.status()}`);
  }

  if (roles.length > 0) {
    const clientsResponse = await request.get(
      `${keycloakUrl}/admin/realms/${realm}/clients?clientId=realm-management`,
      { headers },
    );
    if (!clientsResponse.ok()) {
      throw new Error(`Could not find realm-management: ${clientsResponse.status()}`);
    }
    const clients = (await clientsResponse.json()) as Array<{ id: string }>;
    const clientId = clients[0]?.id;
    if (!clientId) {
      throw new Error(`The ${realm} realm has no realm-management client.`);
    }

    const roleRepresentations = await Promise.all(
      roles.map(async (roleName) => {
        const response = await request.get(
          `${keycloakUrl}/admin/realms/${realm}/clients/${clientId}/roles/${roleName}`,
          { headers },
        );
        if (!response.ok()) {
          throw new Error(`Could not read the ${roleName} role: ${response.status()}`);
        }
        return response.json();
      }),
    );
    const assigned = await request.post(
      `${keycloakUrl}/admin/realms/${realm}/users/${userId}/role-mappings/clients/${clientId}`,
      { headers, data: roleRepresentations },
    );
    if (!assigned.ok()) {
      throw new Error(`Could not assign test roles: ${assigned.status()}`);
    }
  }

  return { id: userId, username, password };
};

export const deleteRealmUser = async (
  request: APIRequestContext,
  realm: string,
  userId: string,
) => {
  const token = await adminToken(request);
  const deleted = await request.delete(`${keycloakUrl}/admin/realms/${realm}/users/${userId}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!deleted.ok()) {
    throw new Error(`Could not delete the test user: ${deleted.status()}`);
  }
};

const signIn = async (page: Page) => {
  await page.locator("#username").fill(process.env.KEYCLOAK_ADMIN_USERNAME ?? "admin");
  await page.locator("#password").fill(process.env.KEYCLOAK_ADMIN_PASSWORD ?? "admin");
  await page.locator("#kc-login").click();
};

export const openAdminRealm = async (page: Page, realm: string) => {
  await page.goto(`${keycloakUrl}/admin/master/console/#/${realm}/`);
  await page.reload();
};

export const openRealmAdminConsole = async (
  page: Page,
  realm: string,
  user: Pick<TestRealmUser, "username" | "password">,
  route = `${realm}/`,
) => {
  await page.goto(`${keycloakUrl}/admin/${realm}/console/#/${route}`);
  await page.locator("#username").fill(user.username);
  await page.locator("#password").fill(user.password);
  await page.locator("#kc-login").click();
};

export const openEudiHubPage = async (page: Page) => {
  await page.goto(`${keycloakUrl}/admin/master/console/#/test/eudi-hub`);
  await signIn(page);
  await page.getByTestId("eudiHubToken").waitFor();
};

const getOpenId4VpAuthenticatorConfig = async (
  request: APIRequestContext,
  realm: string,
): Promise<Record<string, string> | undefined> => {
  const token = await adminToken(request);
  const headers = { Authorization: `Bearer ${token}` };

  const flowsResponse = await request.get(
    `${keycloakUrl}/admin/realms/${realm}/authentication/flows`,
    { headers },
  );
  if (!flowsResponse.ok()) {
    throw new Error(`Could not list authentication flows: ${flowsResponse.status()}`);
  }
  const flows = (await flowsResponse.json()) as Array<{ alias?: string }>;
  const flow = flows.find((candidate) => candidate.alias === "oid4vp auth");
  if (!flow?.alias) {
    throw new Error(`The ${realm} realm has no 'oid4vp auth' flow.`);
  }

  const executionsResponse = await request.get(
    `${keycloakUrl}/admin/realms/${realm}/authentication/flows/${encodeURIComponent(flow.alias)}/executions`,
    { headers },
  );
  if (!executionsResponse.ok()) {
    throw new Error(`Could not list the 'oid4vp auth' executions: ${executionsResponse.status()}`);
  }
  const executions = (await executionsResponse.json()) as Array<{
    providerId?: string;
    authenticationConfig?: string;
  }>;
  const execution = executions.find((candidate) => candidate.providerId === "oid4vp-authenticator");
  if (!execution?.authenticationConfig) {
    throw new Error("The 'oid4vp auth' flow has no configured OpenID4VP authenticator.");
  }

  const configResponse = await request.get(
    `${keycloakUrl}/admin/realms/${realm}/authentication/config/${execution.authenticationConfig}`,
    { headers },
  );
  if (!configResponse.ok()) {
    throw new Error(
      `Could not read the OpenID4VP authenticator configuration: ${configResponse.status()}`,
    );
  }
  const config = (await configResponse.json()) as {
    config?: Record<string, string>;
  };
  return config.config;
};

/** Reads the accessCertificate persisted on the realm's OpenID4VP authenticator. */
export const getStoredAccessCertificate = async (
  request: APIRequestContext,
  realm = "test",
): Promise<string | undefined> =>
  (await getOpenId4VpAuthenticatorConfig(request, realm))?.accessCertificate;

/** Reads the global registrationCertificate persisted on the realm's OpenID4VP authenticator. */
export const getStoredRegistrationCertificate = async (
  request: APIRequestContext,
  realm = "test",
): Promise<string | undefined> =>
  (await getOpenId4VpAuthenticatorConfig(request, realm))?.registrationCertificate;

/** Reads the issuer_info registration certificate persisted on the realm. */
export const getStoredIssuerInfoRegistrationCertificate = async (
  request: APIRequestContext,
  realm = "test",
): Promise<string | undefined> => {
  const token = await adminToken(request);
  const headers = { Authorization: `Bearer ${token}` };
  const response = await request.get(`${keycloakUrl}/admin/realms/${realm}`, { headers });
  if (!response.ok()) {
    throw new Error(`Could not read realm ${realm}: ${response.status()}`);
  }
  const realmRepresentation = (await response.json()) as {
    attributes?: Record<string, string>;
  };
  const rawIssuerInfo = realmRepresentation.attributes?.["oid4vci.issuer_info"];
  if (!rawIssuerInfo) {
    return undefined;
  }
  const issuerInfo = JSON.parse(rawIssuerInfo) as Array<{ format?: string; data?: unknown }>;
  const entry = issuerInfo.find((candidate) => candidate.format === "registration_cert");
  return typeof entry?.data === "string" ? entry.data : undefined;
};

const findClientScopeId = async (
  request: APIRequestContext,
  realm: string,
  name: string,
): Promise<string | undefined> => {
  const token = await adminToken(request);
  const response = await request.get(`${keycloakUrl}/admin/realms/${realm}/client-scopes`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok()) {
    throw new Error(`Could not list client scopes: ${response.status()}`);
  }
  const scopes = (await response.json()) as Array<{ id: string; name?: string }>;
  return scopes.find((candidate) => candidate.name === name)?.id;
};

/** Creates an OID4VC credential client scope when missing, for real target detection. */
export const ensureOid4vcClientScope = async (
  request: APIRequestContext,
  realm: string,
  name: string,
  credentialType: string,
) => {
  if (await findClientScopeId(request, realm, name)) {
    return;
  }
  const token = await adminToken(request);
  const response = await request.post(`${keycloakUrl}/admin/realms/${realm}/client-scopes`, {
    headers: { Authorization: `Bearer ${token}` },
    data: {
      name,
      protocol: "oid4vc",
      attributes: {
        "vc.credential_configuration_id": name,
        "vc.verifiable_credential_type": credentialType,
        "vc.format": "dc+sd-jwt",
      },
    },
  });
  if (!response.ok()) {
    throw new Error(`Could not create the OID4VC client scope: ${response.status()}`);
  }
};

/** Makes a stub-selectable token that satisfies the page's three-part JWT check. */
export const portalToken = (scenario: string) =>
  `${scenario}-${crypto.randomUUID()}.payload.signature`;
