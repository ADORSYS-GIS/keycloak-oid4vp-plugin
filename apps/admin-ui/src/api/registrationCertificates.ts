import type {
  EudiHubCredential,
  EudiHubCredentialClaim,
  EudiHubRegistrationCertificateRequest,
  EudiHubRegistrationCertificateResult,
  EudiHubRegistrationTarget,
  EudiHubRegistrationTargets,
} from "./models";
import { endpoint, errorDetail } from "./common";

const credentialList = (value: unknown): EudiHubCredential[] =>
  Array.isArray(value)
    ? value
        .filter(
          (item): item is EudiHubCredential =>
            (item?.format === "dc+sd-jwt" || item?.format === "mso_mdoc") &&
            typeof item?.type === "string",
        )
        .map((item) => ({
          format: item.format,
          type: item.type,
          claims: Array.isArray(item.claims)
            ? item.claims
                .filter((claim): claim is EudiHubCredentialClaim => Array.isArray(claim?.path))
                .map((claim) => ({
                  path: claim.path.filter(
                    (segment): segment is string => typeof segment === "string",
                  ),
                }))
            : undefined,
        }))
    : [];

const registrationTargetList = (value: unknown): EudiHubRegistrationTarget[] =>
  Array.isArray(value)
    ? value
        .filter(
          (item): item is EudiHubRegistrationTarget =>
            typeof item?.id === "string" &&
            (item?.kind === "presentation" || item?.kind === "issuance"),
        )
        .map((item) => ({
          id: item.id,
          kind: item.kind,
          label: typeof item.label === "string" ? item.label : item.id,
          credentials: credentialList(item.credentials),
          registrationCertificate:
            typeof item.registrationCertificate === "string" ? item.registrationCertificate : null,
          expirationDate: typeof item.expirationDate === "string" ? item.expirationDate : null,
        }))
    : [];

export async function fetchRegistrationTargets(
  realm: string,
  keycloakToken: string,
): Promise<EudiHubRegistrationTargets> {
  const response = await fetch(endpoint(realm, "registration-certificate/targets"), {
    method: "GET",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${keycloakToken}`,
    },
  });

  if (!response.ok) {
    throw new Error(await errorDetail(response));
  }

  const body = (await response.json()) as Partial<EudiHubRegistrationTargets>;
  return {
    presentation: registrationTargetList(body.presentation),
    issuance: registrationTargetList(body.issuance),
  };
}

export async function requestRegistrationCertificate(
  realm: string,
  keycloakToken: string,
  request: EudiHubRegistrationCertificateRequest,
): Promise<EudiHubRegistrationCertificateResult> {
  const response = await fetch(endpoint(realm, "registration-certificate"), {
    method: "POST",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${keycloakToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(request),
  });

  if (!response.ok) {
    throw new Error(await errorDetail(response));
  }

  const body = (await response.json()) as Partial<EudiHubRegistrationCertificateResult>;
  if (typeof body.registrationCertificate !== "string" || !body.registrationCertificate) {
    throw new Error("The server answered without a registration certificate.");
  }
  return {
    registrationCertificate: body.registrationCertificate,
    name: typeof body.name === "string" ? body.name : undefined,
    environment: typeof body.environment === "string" ? body.environment : undefined,
    expirationDate: typeof body.expirationDate === "string" ? body.expirationDate : undefined,
    credentialRequestId:
      typeof body.credentialRequestId === "string" ? body.credentialRequestId : undefined,
    reusedCredentialRequest:
      typeof body.reusedCredentialRequest === "boolean" ? body.reusedCredentialRequest : undefined,
    credentialIssuanceIds: Array.isArray(body.credentialIssuanceIds)
      ? body.credentialIssuanceIds.filter((id): id is string => typeof id === "string")
      : undefined,
    reusedCertificate:
      typeof body.reusedCertificate === "boolean" ? body.reusedCertificate : undefined,
  };
}
