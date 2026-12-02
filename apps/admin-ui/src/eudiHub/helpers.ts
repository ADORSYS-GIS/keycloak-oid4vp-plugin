import type {
  EudiHubCredential,
  EudiHubOrganization,
  EudiHubRegistrationCertificateResult,
  EudiHubRegistrationTarget,
} from "../api";

export type RegistrationKind = "presentation" | "issuance";

export type EditableCredential = {
  format: EudiHubCredential["format"];
  type: string;
  claims: string;
};

export type RegistrationForm = {
  kind: RegistrationKind;
  targetId: string;
  name: string;
  supportUri: string;
  infoUri: string;
  privacyPolicy: string;
  identifierType: string;
  identifierValue: string;
  serviceDescriptionDe: string;
  serviceDescriptionEn: string;
  purposeDe: string;
  purposeEn: string;
  credentials: EditableCredential[];
  result: EudiHubRegistrationCertificateResult | null;
};

export const MAX_CERTIFICATE_NAME_LENGTH = 90;

export const IDENTIFIER_TYPES = [
  "http://data.europa.eu/eudi/id/EUID",
  "http://data.europa.eu/eudi/id/LEI",
  "http://data.europa.eu/eudi/id/EORI-No",
  "http://data.europa.eu/eudi/id/VATIN",
  "http://data.europa.eu/eudi/id/TIN",
  "http://data.europa.eu/eudi/id/Excise",
  "http://data.eudi-hub.de/eudi/id/DatenuebermittlerPseudonymId",
  "http://data.eudi-hub.de/eudi/id/Handelsregisternummer",
];

const randomSuffix = () =>
  Array.from(crypto.getRandomValues(new Uint8Array(4)))
    .map((byte) => byte.toString(36).padStart(2, "0"))
    .join("")
    .slice(0, 6)
    .toUpperCase();

export const createDefaultCertificateName = () => `Access Certificate ${randomSuffix()}`;

export const createDefaultRegistrationName = () => `Registration Certificate ${randomSuffix()}`;

export const createDefaultRegistrationForm = (): RegistrationForm => ({
  kind: "presentation",
  targetId: "",
  name: createDefaultRegistrationName(),
  supportUri: "",
  infoUri: "",
  privacyPolicy: "",
  identifierType: IDENTIFIER_TYPES[0],
  identifierValue: "",
  serviceDescriptionDe: "",
  serviceDescriptionEn: "",
  purposeDe: "",
  purposeEn: "",
  credentials: [],
  result: null,
});

export const toEditableCredentials = (credentials: EudiHubCredential[]): EditableCredential[] =>
  credentials.map((credential) => ({
    format: credential.format,
    type: credential.type,
    claims: (credential.claims ?? []).map((claim) => claim.path.join(", ")).join("\n"),
  }));

export const withRegistrationTarget = (
  current: RegistrationForm,
  target: EudiHubRegistrationTarget,
): RegistrationForm => ({
  ...current,
  targetId: target.id,
  name: current.name.trim() ? current.name : createDefaultRegistrationName(),
  credentials: toEditableCredentials(target.credentials),
});

export const withRegistrationOrganization = (
  current: RegistrationForm,
  organization: EudiHubOrganization,
): RegistrationForm => {
  const identifier = organization.identifiers[0];
  const descriptions = organization.serviceDescriptions[0]?.descriptions ?? [];
  const german = descriptions.find((text) => text.lang === "de")?.content ?? "";
  const english = descriptions.find((text) => text.lang === "en")?.content ?? "";
  return {
    ...current,
    supportUri: organization.supportUris[0] ?? "",
    infoUri: organization.infoUris[0] ?? "",
    privacyPolicy: organization.privacyPolicyUris[0] ?? "",
    identifierType: identifier?.type ?? IDENTIFIER_TYPES[0],
    identifierValue: identifier?.value ?? "",
    serviceDescriptionDe: german,
    serviceDescriptionEn: english,
    purposeDe: german,
    purposeEn: english,
  };
};

export const parseClaimPaths = (value: string): string[][] =>
  value
    .split(/\r?\n/)
    .map((line) =>
      line
        .split(",")
        .map((segment) => segment.trim())
        .filter(Boolean),
    )
    .filter((path) => path.length > 0);

const BEARER_PREFIX = "bearer ";
const JWT_PATTERN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

// The portal hands out the value of the Authorization header, so the pasted
// token may or may not start with "Bearer ". This method normalizes the value
// to not include the prefix.
export const normalizeToken = (value: string) => {
  const trimmed = value.trim();
  return trimmed.toLowerCase().startsWith(BEARER_PREFIX)
    ? trimmed.slice(BEARER_PREFIX.length).trim()
    : trimmed;
};

export const isJwt = (value: string) => JWT_PATTERN.test(normalizeToken(value));
