import type { EudiHubAccessCertificateRequest, EudiHubAccessCertificateResult } from "./models";
import { endpoint, errorDetail } from "./common";

type AccessCertificateResponse = {
  accessCertificate?: string;
  name?: string;
};

export async function requestAccessCertificate(
  realm: string,
  keycloakToken: string,
  request: EudiHubAccessCertificateRequest,
  signal?: AbortSignal,
): Promise<EudiHubAccessCertificateResult> {
  const response = await fetch(endpoint(realm, "access-certificate"), {
    method: "POST",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${keycloakToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(request),
    signal,
  });

  if (!response.ok) {
    throw new Error(await errorDetail(response));
  }

  const body = (await response.json()) as AccessCertificateResponse;
  if (typeof body.accessCertificate !== "string" || !body.accessCertificate) {
    throw new Error("The server answered without an access certificate.");
  }
  return {
    accessCertificate: body.accessCertificate,
    name: typeof body.name === "string" && body.name ? body.name : undefined,
  };
}
