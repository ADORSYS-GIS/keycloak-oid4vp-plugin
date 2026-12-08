import { environment } from "../environment";
import type {
  EudiHubEnvironment,
  EudiHubIdentifier,
  EudiHubLocalizedText,
  EudiHubOrganization,
  EudiHubServiceDescription,
} from "./models";

type OrganizationsResponse = {
  organizations?: EudiHubOrganization[];
};

type ErrorResponse = {
  error?: string;
  error_description?: string;
};

// The EUDI Hub only allows its own portal origin through CORS, so the browser
// cannot call it directly. The plugin exposes a Keycloak Admin API extension
// that proxies the request server-side with the pasted portal token.
export const endpoint = (realm: string, path: string) =>
  `${environment.serverBaseUrl}/admin/realms/${encodeURIComponent(realm)}/eudi-hub/${path}`;

export const errorDetail = async (response: Response) => {
  try {
    const body = (await response.json()) as ErrorResponse;
    return body.error_description || body.error || `HTTP ${response.status}`;
  } catch {
    return `HTTP ${response.status}`;
  }
};

const stringList = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];

const localizedTextList = (value: unknown): EudiHubLocalizedText[] =>
  Array.isArray(value)
    ? value
        .filter(
          (item): item is EudiHubLocalizedText =>
            typeof item?.lang === "string" && typeof item?.content === "string",
        )
        .map((item) => ({ lang: item.lang, content: item.content }))
    : [];

const identifierList = (value: unknown): EudiHubIdentifier[] =>
  Array.isArray(value)
    ? value
        .filter(
          (item): item is EudiHubIdentifier =>
            typeof item?.type === "string" && typeof item?.value === "string",
        )
        .map((item) => ({ type: item.type, value: item.value }))
    : [];

const serviceDescriptionList = (value: unknown): EudiHubServiceDescription[] =>
  Array.isArray(value)
    ? value
        .filter(
          (item): item is EudiHubServiceDescription =>
            typeof item?.name === "string" && Array.isArray(item?.descriptions),
        )
        .map((item) => ({
          name: item.name,
          descriptions: localizedTextList(item.descriptions),
        }))
    : [];

export async function fetchOrganizations(
  realm: string,
  keycloakToken: string,
  portalToken: string,
  signal?: AbortSignal,
): Promise<EudiHubOrganization[]> {
  const response = await fetch(endpoint(realm, "organizations"), {
    method: "POST",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${keycloakToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ token: portalToken }),
    signal,
  });

  if (!response.ok) {
    throw new Error(await errorDetail(response));
  }

  const body = (await response.json()) as OrganizationsResponse;
  if (!Array.isArray(body.organizations)) {
    throw new Error("The server answered without a list of organizations.");
  }

  return body.organizations
    .filter(
      (organization): organization is EudiHubOrganization =>
        typeof organization?.id === "string" && typeof organization?.name === "string",
    )
    .map((organization) => ({
      id: organization.id,
      name: organization.name,
      environments: Array.isArray(organization.environments)
        ? organization.environments.filter(
            (environment): environment is EudiHubEnvironment =>
              environment === "sandbox" || environment === "live",
          )
        : [],
      supportUris: stringList(organization.supportUris),
      identifiers: identifierList(organization.identifiers),
      serviceDescriptions: serviceDescriptionList(organization.serviceDescriptions),
      privacyPolicyUris: stringList(organization.privacyPolicyUris),
      infoUris: stringList(organization.infoUris),
    }));
}
