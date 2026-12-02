export type EudiHubEnvironment = "sandbox" | "live";

export type EudiHubLocalizedText = {
  lang: string;
  content: string;
};

export type EudiHubIdentifier = {
  type: string;
  value: string;
};

export type EudiHubServiceDescription = {
  name: string;
  descriptions: EudiHubLocalizedText[];
};

export type EudiHubOrganization = {
  id: string;
  name: string;
  environments: EudiHubEnvironment[];
  supportUris: string[];
  identifiers: EudiHubIdentifier[];
  serviceDescriptions: EudiHubServiceDescription[];
  privacyPolicyUris: string[];
  infoUris: string[];
};

export type EudiHubAccessCertificateResult = {
  accessCertificate: string;
  name?: string;
};

export type EudiHubAccessCertificateRequest = {
  token: string;
  organizationId: string;
  environment: EudiHubEnvironment;
  supportUri: string;
  name: string;
};

export type EudiHubCredentialClaim = {
  path: string[];
};

export type EudiHubCredential = {
  format: "dc+sd-jwt" | "mso_mdoc";
  type: string;
  claims?: EudiHubCredentialClaim[];
};

export type EudiHubRegistrationTarget = {
  id: string;
  kind: "presentation" | "issuance";
  label: string;
  credentials: EudiHubCredential[];
  registrationCertificate?: string | null;
  expirationDate?: string | null;
};

export type EudiHubRegistrationTargets = {
  presentation: EudiHubRegistrationTarget[];
  issuance: EudiHubRegistrationTarget[];
};

export type EudiHubRegistrationCertificateRequest = {
  token: string;
  organizationId: string;
  environment: EudiHubEnvironment;
  type: "presentation" | "issuance";
  targetId: string;
  name: string;
  supportUri: string;
  infoUri: string;
  privacyPolicy?: string;
  identifier: EudiHubIdentifier;
  serviceDescription: EudiHubLocalizedText[];
  purpose?: EudiHubLocalizedText[];
  credentials: EudiHubCredential[];
};

export type EudiHubRegistrationCertificateResult = {
  registrationCertificate: string;
  name?: string;
  environment?: string;
  expirationDate?: string;
  credentialRequestId?: string;
  reusedCredentialRequest?: boolean;
  credentialIssuanceIds?: string[];
  reusedCertificate?: boolean;
};
