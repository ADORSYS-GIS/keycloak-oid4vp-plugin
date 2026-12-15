import { useEnvironment, useRealm } from "@keycloak/keycloak-admin-ui";
import { useAlerts } from "@keycloak/keycloak-ui-shared";
import {
  ActionGroup,
  AlertVariant,
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  Form,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  InputGroup,
  InputGroupItem,
  PageSection,
  Spinner,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import { SyncAltIcon } from "@patternfly/react-icons";
import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  fetchRegistrationTargets,
  requestRegistrationCertificate,
  type EudiHubEnvironment,
  type EudiHubOrganization,
  type EudiHubRegistrationTargets,
} from "../api";
import { HelpLabel } from "../HelpLabel";
import { ConnectionFields, PortalTokenGuidance } from "./ConnectionFields";
import {
  createDefaultRegistrationForm,
  MAX_CERTIFICATE_NAME_LENGTH,
  normalizeToken,
  parseClaimPaths,
  toEditableCredentials,
  withRegistrationOrganization,
  withRegistrationTarget,
  type EditableCredential,
  type RegistrationForm,
  type RegistrationKind,
} from "./helpers";

type RegistrationCertificateTabProps = {
  token: string;
  onTokenChange: (value: string) => void;
  onClearTokenAfterSuccess: () => void;
  tokenIsJwt: boolean;
  organizationId: string;
  organizations: EudiHubOrganization[];
  organizationsLoading: boolean;
  onOrganizationChange: (organizationId: string) => void;
  onRefreshOrganizations: () => void;
  organizationStatus: string | null;
  environment: EudiHubEnvironment;
  onEnvironmentChange: (environment: EudiHubEnvironment) => void;
  environmentOptions: EudiHubEnvironment[];
  selectedOrganization: EudiHubOrganization | undefined;
};

export const RegistrationCertificateTab = ({
  token,
  onTokenChange,
  onClearTokenAfterSuccess,
  tokenIsJwt,
  organizationId,
  organizations,
  organizationsLoading,
  onOrganizationChange,
  onRefreshOrganizations,
  organizationStatus,
  environment,
  onEnvironmentChange,
  environmentOptions,
  selectedOrganization,
}: RegistrationCertificateTabProps) => {
  const { t } = useTranslation();
  const { keycloak } = useEnvironment();
  const { realm } = useRealm();
  const { addAlert, addError } = useAlerts();
  const [registrationTargets, setRegistrationTargets] = useState<EudiHubRegistrationTargets>({
    presentation: [],
    issuance: [],
  });
  const [registrationTargetsLoading, setRegistrationTargetsLoading] = useState(false);
  const [registration, setRegistration] = useState<RegistrationForm>(createDefaultRegistrationForm);
  const [registrationRequesting, setRegistrationRequesting] = useState(false);
  const targetsAbort = useRef<AbortController | null>(null);
  const targetsSequence = useRef(0);
  const issuanceAbort = useRef<AbortController | null>(null);

  const formDisabled = registrationRequesting || registration.result !== null;

  const setRegistrationField = <K extends keyof RegistrationForm>(
    key: K,
    value: RegistrationForm[K],
  ) => setRegistration((current) => ({ ...current, [key]: value }));

  const loadRegistrationTargets = useCallback(async () => {
    const sequence = ++targetsSequence.current;
    targetsAbort.current?.abort();
    const controller = new AbortController();
    targetsAbort.current = controller;
    setRegistrationTargetsLoading(true);
    try {
      await keycloak.updateToken(30);
      if (controller.signal.aborted || sequence !== targetsSequence.current) {
        return;
      }
      const adminToken = keycloak.token;
      if (!adminToken) {
        throw new Error("The admin console session has no access token.");
      }

      const loaded = await fetchRegistrationTargets(realm, adminToken, controller.signal);
      if (controller.signal.aborted || sequence !== targetsSequence.current) {
        return;
      }
      setRegistrationTargets(loaded);
      setRegistration((current) => {
        const targets = current.kind === "presentation" ? loaded.presentation : loaded.issuance;
        const target = targets.find((candidate) => candidate.id === current.targetId) ?? targets[0];
        return target
          ? withRegistrationTarget(current, target)
          : { ...current, targetId: "", credentials: [] };
      });
    } catch (error) {
      if (controller.signal.aborted || sequence !== targetsSequence.current) {
        return;
      }
      addError("eudiHubRegistrationTargetsError", error);
    } finally {
      if (targetsAbort.current === controller) {
        targetsAbort.current = null;
      }
      if (sequence === targetsSequence.current) {
        setRegistrationTargetsLoading(false);
      }
    }
  }, [addError, keycloak, realm]);

  useEffect(() => {
    void loadRegistrationTargets();
    return () => {
      targetsSequence.current += 1;
      targetsAbort.current?.abort();
    };
  }, [loadRegistrationTargets]);

  // Abort a pending issuance if the token or realm changes, or the page is
  // left, so a stale response cannot populate another context.
  useEffect(
    () => () => {
      issuanceAbort.current?.abort();
    },
    [token, realm],
  );

  useEffect(() => {
    if (selectedOrganization) {
      setRegistration((current) => withRegistrationOrganization(current, selectedOrganization));
    }
  }, [selectedOrganization]);

  const registrationTargetOptions =
    registration.kind === "presentation"
      ? registrationTargets.presentation
      : registrationTargets.issuance;
  const supportUriOptions = selectedOrganization?.supportUris ?? [];
  const privacyPolicyOptions = selectedOrganization?.privacyPolicyUris ?? [];
  const infoUriOptions = selectedOrganization?.infoUris ?? [];
  const organizationIdentifiers = selectedOrganization?.identifiers ?? [];
  const selectedIdentifierIndex = organizationIdentifiers.findIndex(
    (identifier) =>
      identifier.type === registration.identifierType &&
      identifier.value === registration.identifierValue,
  );
  const serviceDescriptionOptions = selectedOrganization?.serviceDescriptions ?? [];
  const selectedServiceDescriptionIndex = serviceDescriptionOptions.findIndex(
    (serviceDescription) => {
      const german =
        serviceDescription.descriptions.find((text) => text.lang === "de")?.content ?? "";
      const english =
        serviceDescription.descriptions.find((text) => text.lang === "en")?.content ?? "";
      return (
        german === registration.serviceDescriptionDe &&
        english === registration.serviceDescriptionEn
      );
    },
  );
  const canRequestRegistration =
    tokenIsJwt &&
    !!organizationId &&
    environmentOptions.includes(environment) &&
    (supportUriOptions.length === 0 || supportUriOptions.includes(registration.supportUri)) &&
    (infoUriOptions.length === 0 || infoUriOptions.includes(registration.infoUri)) &&
    (registration.kind !== "presentation" ||
      privacyPolicyOptions.length === 0 ||
      privacyPolicyOptions.includes(registration.privacyPolicy)) &&
    !organizationsLoading &&
    !registrationTargetsLoading &&
    !registrationRequesting &&
    registration.result === null &&
    registration.credentials.some((credential) => credential.type.trim()) &&
    !!registration.identifierValue.trim() &&
    !!registration.serviceDescriptionDe.trim() &&
    !!registration.serviceDescriptionEn.trim() &&
    !!registration.supportUri.trim() &&
    !!registration.infoUri.trim() &&
    (registration.kind !== "presentation" ||
      (!!registration.privacyPolicy.trim() &&
        !!registration.purposeDe.trim() &&
        !!registration.purposeEn.trim()));

  const submitRegistration = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!canRequestRegistration) {
      return;
    }

    const controller = new AbortController();
    issuanceAbort.current = controller;
    setRegistrationRequesting(true);
    try {
      await keycloak.updateToken(30);
      if (controller.signal.aborted) {
        return;
      }
      const adminToken = keycloak.token;
      if (!adminToken) {
        throw new Error("The admin console session has no access token.");
      }

      const serviceDescription = [
        { lang: "de", content: registration.serviceDescriptionDe.trim() },
        { lang: "en", content: registration.serviceDescriptionEn.trim() },
      ].filter((text) => text.content);
      const purpose = [
        { lang: "de", content: registration.purposeDe.trim() },
        { lang: "en", content: registration.purposeEn.trim() },
      ].filter((text) => text.content);
      const credentials = registration.credentials
        .filter((credential) => credential.type.trim())
        .map((credential) => ({
          format: credential.format,
          type: credential.type.trim(),
          ...(registration.kind === "presentation"
            ? { claims: parseClaimPaths(credential.claims).map((path) => ({ path })) }
            : {}),
        }));

      const result = await requestRegistrationCertificate(
        realm,
        adminToken,
        {
          token: normalizeToken(token),
          organizationId,
          environment,
          type: registration.kind,
          targetId: registration.targetId,
          name: registration.name.trim(),
          supportUri: registration.supportUri.trim(),
          infoUri: registration.infoUri.trim(),
          privacyPolicy:
            registration.kind === "presentation" ? registration.privacyPolicy.trim() : undefined,
          identifier: {
            type: registration.identifierType,
            value: registration.identifierValue.trim(),
          },
          serviceDescription,
          purpose: registration.kind === "presentation" ? purpose : undefined,
          credentials,
        },
        controller.signal,
      );
      if (controller.signal.aborted) {
        return;
      }
      setRegistration((current) => ({ ...current, result }));
      if (result.name && result.name !== registration.name) {
        setRegistrationField("name", result.name);
      }
      // The portal token is a short-lived secret; clear it while keeping the
      // submitted organization context visible and disabled.
      onClearTokenAfterSuccess();
      addAlert(
        t(
          result.reusedCertificate
            ? "eudiHubRegistrationCertificateReused"
            : "eudiHubRegistrationCertificateSuccess",
        ),
        AlertVariant.success,
      );
    } catch (error) {
      if (controller.signal.aborted) {
        return;
      }
      addError("eudiHubRegistrationCertificateError", error);
    } finally {
      if (issuanceAbort.current === controller) {
        issuanceAbort.current = null;
        setRegistrationRequesting(false);
      }
    }
  };

  const changeRegistrationKind = (kind: RegistrationKind) => {
    const targets =
      kind === "presentation" ? registrationTargets.presentation : registrationTargets.issuance;
    setRegistration((current) => {
      const target = targets.find((candidate) => candidate.id === current.targetId) ?? targets[0];
      return {
        ...(target ? withRegistrationTarget(current, target) : current),
        kind,
        targetId: target?.id ?? "",
        credentials: target ? toEditableCredentials(target.credentials) : [],
        result: null,
      };
    });
  };

  const changeRegistrationTarget = (targetId: string) => {
    const target = registrationTargetOptions.find((candidate) => candidate.id === targetId);
    if (target) {
      setRegistration((current) => ({
        ...withRegistrationTarget(current, target),
        result: null,
      }));
    }
  };

  const updateCredential = <K extends keyof EditableCredential>(
    index: number,
    key: K,
    value: EditableCredential[K],
  ) => {
    setRegistration((current) => ({
      ...current,
      credentials: current.credentials.map((credential, candidateIndex) =>
        candidateIndex === index ? { ...credential, [key]: value } : credential,
      ),
    }));
  };

  const addCredential = () => {
    setRegistration((current) => ({
      ...current,
      credentials: [...current.credentials, { format: "dc+sd-jwt", type: "", claims: "" }],
    }));
  };

  const removeCredential = (index: number) => {
    setRegistration((current) => ({
      ...current,
      credentials: current.credentials.filter((_, candidateIndex) => candidateIndex !== index),
    }));
  };

  return (
    <PageSection variant="light" className="keycloak__form">
      <Form isHorizontal onSubmit={submitRegistration}>
        <ConnectionFields
          idPrefix="eudiHubRegistration"
          token={token}
          onTokenChange={onTokenChange}
          tokenGuidance={<PortalTokenGuidance />}
          disabled={formDisabled}
          organizationId={organizationId}
          onOrganizationChange={onOrganizationChange}
          organizations={organizations}
          organizationsLoading={organizationsLoading}
          onRefreshOrganizations={onRefreshOrganizations}
          tokenIsJwt={tokenIsJwt}
          organizationStatus={organizationStatus}
          environment={environment}
          onEnvironmentChange={onEnvironmentChange}
          environmentOptions={environmentOptions}
        />

        <FormGroup
          label={t("eudiHubRegistrationKind")}
          fieldId="eudiHubRegistrationKind"
          labelIcon={
            <HelpLabel
              helpText={t("eudiHubRegistrationKindHelp")}
              fieldLabelId="eudiHubRegistrationKind"
            />
          }
          isRequired
        >
          <FormSelect
            id="eudiHubRegistrationKind"
            data-testid="eudiHubRegistrationKind"
            value={registration.kind}
            onChange={(_event, value) => changeRegistrationKind(value as RegistrationKind)}
            isDisabled={formDisabled || registrationTargetsLoading}
            isRequired
          >
            <FormSelectOption
              value="presentation"
              label={t("eudiHubRegistrationKind_presentation")}
            />
            <FormSelectOption value="issuance" label={t("eudiHubRegistrationKind_issuance")} />
          </FormSelect>
        </FormGroup>

        <FormGroup
          label={t("eudiHubRegistrationTarget")}
          fieldId="eudiHubRegistrationTarget"
          labelIcon={
            <HelpLabel
              helpText={t("eudiHubRegistrationTargetHelp")}
              fieldLabelId="eudiHubRegistrationTarget"
            />
          }
          isRequired
        >
          <InputGroup>
            <InputGroupItem isFill>
              <FormSelect
                id="eudiHubRegistrationTarget"
                data-testid="eudiHubRegistrationTarget"
                value={registration.targetId}
                onChange={(_event, value) => changeRegistrationTarget(value)}
                isDisabled={
                  formDisabled || registrationTargetsLoading || registration.kind === "issuance"
                }
                isRequired
              >
                {registrationTargetOptions.map((target) => (
                  <FormSelectOption
                    key={target.id}
                    value={target.id}
                    label={
                      target.id === "global"
                        ? t("eudiHubRegistrationTargetGlobal")
                        : target.id === "issuer"
                          ? t("eudiHubRegistrationTargetIssuer")
                          : target.label
                    }
                  />
                ))}
              </FormSelect>
            </InputGroupItem>
            <InputGroupItem>
              <Button
                variant="control"
                type="button"
                aria-label={t("eudiHubRegistrationTargetsRefresh")}
                onClick={() => void loadRegistrationTargets()}
                isDisabled={formDisabled || registrationTargetsLoading}
              >
                {registrationTargetsLoading ? <Spinner size="md" /> : <SyncAltIcon />}
              </Button>
            </InputGroupItem>
          </InputGroup>
          <FormHelperText>
            <HelperText>
              {registrationTargetsLoading && (
                <HelperTextItem>{t("eudiHubRegistrationTargetsLoading")}</HelperTextItem>
              )}
              {!registrationTargetsLoading && registrationTargetOptions.length === 0 && (
                <HelperTextItem>{t("eudiHubRegistrationTargetsEmpty")}</HelperTextItem>
              )}
            </HelperText>
          </FormHelperText>
        </FormGroup>

        <FormGroup
          label={t("eudiHubRegistrationCredentials")}
          fieldId="eudiHubRegistrationCredentials"
          labelIcon={
            <HelpLabel
              helpText={
                registration.kind === "presentation"
                  ? t("eudiHubRegistrationCredentialsHelp")
                  : t("eudiHubRegistrationIssuancesHelp")
              }
              fieldLabelId="eudiHubRegistrationCredentials"
            />
          }
          isRequired
        >
          {registration.credentials.length === 0 && (
            <FormHelperText>
              <HelperText>
                <HelperTextItem>{t("eudiHubRegistrationNoCredentials")}</HelperTextItem>
              </HelperText>
            </FormHelperText>
          )}
          {registration.credentials.map((credential, index) => (
            <Card key={index} isCompact className="pf-v5-u-mb-md">
              <CardHeader
                actions={{
                  actions: (
                    <Button
                      variant="link"
                      type="button"
                      isDanger
                      onClick={() => removeCredential(index)}
                      isDisabled={formDisabled}
                    >
                      {t("eudiHubRegistrationRemoveCredential")}
                    </Button>
                  ),
                }}
              >
                <CardTitle>{t("eudiHubRegistrationCredential", { index: index + 1 })}</CardTitle>
              </CardHeader>
              <CardBody>
                <FormGroup
                  label={t("eudiHubRegistrationCredentialFormat")}
                  fieldId={`eudiHubRegistrationCredentialFormat-${index}`}
                  className="pf-v5-u-mb-md"
                  isRequired
                >
                  <FormSelect
                    id={`eudiHubRegistrationCredentialFormat-${index}`}
                    value={credential.format}
                    onChange={(_event, value) =>
                      updateCredential(index, "format", value as EditableCredential["format"])
                    }
                    isDisabled={formDisabled}
                    isRequired
                  >
                    <FormSelectOption value="dc+sd-jwt" label="dc+sd-jwt" />
                    <FormSelectOption value="mso_mdoc" label="mso_mdoc" />
                  </FormSelect>
                </FormGroup>
                <FormGroup
                  label={t("eudiHubRegistrationCredentialType")}
                  fieldId={`eudiHubRegistrationCredentialType-${index}`}
                  labelIcon={
                    <HelpLabel
                      helpText={t("eudiHubRegistrationCredentialTypeHelp")}
                      fieldLabelId={`eudiHubRegistrationCredentialType-${index}`}
                    />
                  }
                  className="pf-v5-u-mb-md"
                  isRequired
                >
                  <TextInput
                    id={`eudiHubRegistrationCredentialType-${index}`}
                    placeholder={t("eudiHubRegistrationCredentialTypePlaceholder")}
                    value={credential.type}
                    onChange={(_event, value) => updateCredential(index, "type", value)}
                    isDisabled={formDisabled}
                    isRequired
                  />
                </FormGroup>
                {registration.kind === "presentation" && (
                  <FormGroup
                    label={t("eudiHubRegistrationClaims")}
                    fieldId={`eudiHubRegistrationClaims-${index}`}
                    labelIcon={
                      <HelpLabel
                        helpText={t("eudiHubRegistrationClaimsHelp")}
                        fieldLabelId={`eudiHubRegistrationClaims-${index}`}
                      />
                    }
                    className="pf-v5-u-mb-md"
                    isRequired
                  >
                    <TextArea
                      id={`eudiHubRegistrationClaims-${index}`}
                      placeholder={t("eudiHubRegistrationClaimsPlaceholder")}
                      value={credential.claims}
                      onChange={(_event, value) => updateCredential(index, "claims", value)}
                      rows={2}
                      resizeOrientation="vertical"
                      isDisabled={formDisabled}
                      isRequired
                    />
                  </FormGroup>
                )}
              </CardBody>
            </Card>
          ))}
          <Button
            variant="secondary"
            type="button"
            onClick={addCredential}
            isDisabled={formDisabled}
          >
            {t("eudiHubRegistrationAddCredential")}
          </Button>
        </FormGroup>

        {organizationIdentifiers.length > 1 && (
          <FormGroup
            label={t("eudiHubRegistrationIdentifierValue")}
            fieldId="eudiHubRegistrationIdentifier"
            isRequired
          >
            <FormSelect
              id="eudiHubRegistrationIdentifier"
              data-testid="eudiHubRegistrationIdentifier"
              value={selectedIdentifierIndex >= 0 ? String(selectedIdentifierIndex) : "0"}
              onChange={(_event, value) => {
                const identifier = organizationIdentifiers[Number(value)];
                if (identifier) {
                  setRegistration((current) => ({
                    ...current,
                    identifierType: identifier.type,
                    identifierValue: identifier.value,
                  }));
                }
              }}
              isDisabled={formDisabled}
              isRequired
            >
              {organizationIdentifiers.map((identifier, index) => (
                <FormSelectOption
                  key={`${identifier.type}-${identifier.value}-${index}`}
                  value={String(index)}
                  label={`${identifier.type} — ${identifier.value}`}
                />
              ))}
            </FormSelect>
          </FormGroup>
        )}

        {serviceDescriptionOptions.length > 1 && (
          <FormGroup
            label={t("eudiHubRegistrationServiceDescription")}
            fieldId="eudiHubRegistrationServiceDescription"
            isRequired
          >
            <FormSelect
              id="eudiHubRegistrationServiceDescription"
              data-testid="eudiHubRegistrationServiceDescription"
              value={
                selectedServiceDescriptionIndex >= 0 ? String(selectedServiceDescriptionIndex) : "0"
              }
              onChange={(_event, value) => {
                const serviceDescription = serviceDescriptionOptions[Number(value)];
                if (serviceDescription) {
                  const german =
                    serviceDescription.descriptions.find((text) => text.lang === "de")?.content ??
                    "";
                  const english =
                    serviceDescription.descriptions.find((text) => text.lang === "en")?.content ??
                    "";
                  setRegistration((current) => ({
                    ...current,
                    serviceDescriptionDe: german,
                    serviceDescriptionEn: english,
                  }));
                }
              }}
              isDisabled={formDisabled}
              isRequired
            >
              {serviceDescriptionOptions.map((serviceDescription, index) => (
                <FormSelectOption
                  key={`${serviceDescription.name}-${index}`}
                  value={String(index)}
                  label={serviceDescription.name}
                />
              ))}
            </FormSelect>
          </FormGroup>
        )}

        {registration.kind === "presentation" && (
          <>
            <FormGroup
              label={t("eudiHubRegistrationPurposeDe")}
              fieldId="eudiHubRegistrationPurposeDe"
              isRequired
            >
              <TextArea
                id="eudiHubRegistrationPurposeDe"
                value={registration.purposeDe}
                onChange={(_event, value) => setRegistrationField("purposeDe", value)}
                rows={2}
                resizeOrientation="vertical"
                isDisabled={formDisabled}
                isRequired
              />
            </FormGroup>
            <FormGroup
              label={t("eudiHubRegistrationPurposeEn")}
              fieldId="eudiHubRegistrationPurposeEn"
              isRequired
            >
              <TextArea
                id="eudiHubRegistrationPurposeEn"
                value={registration.purposeEn}
                onChange={(_event, value) => setRegistrationField("purposeEn", value)}
                rows={2}
                resizeOrientation="vertical"
                isDisabled={formDisabled}
                isRequired
              />
            </FormGroup>
            {privacyPolicyOptions.length > 1 && (
              <FormGroup
                label={t("eudiHubRegistrationPrivacyPolicy")}
                fieldId="eudiHubRegistrationPrivacyPolicy"
                isRequired
              >
                <FormSelect
                  id="eudiHubRegistrationPrivacyPolicy"
                  data-testid="eudiHubRegistrationPrivacyPolicy"
                  value={registration.privacyPolicy}
                  onChange={(_event, value) => setRegistrationField("privacyPolicy", value)}
                  isDisabled={formDisabled}
                  isRequired
                >
                  {privacyPolicyOptions.map((privacyPolicy) => (
                    <FormSelectOption
                      key={privacyPolicy}
                      value={privacyPolicy}
                      label={privacyPolicy}
                    />
                  ))}
                </FormSelect>
              </FormGroup>
            )}
          </>
        )}

        {supportUriOptions.length > 1 && (
          <FormGroup
            label={t("eudiHubSupportUri")}
            fieldId="eudiHubRegistrationSupportUri"
            labelIcon={
              <HelpLabel
                helpText={t("eudiHubRegistrationSupportUriHelp")}
                fieldLabelId="eudiHubRegistrationSupportUri"
              />
            }
            isRequired
          >
            <FormSelect
              id="eudiHubRegistrationSupportUri"
              data-testid="eudiHubRegistrationSupportUri"
              value={registration.supportUri}
              onChange={(_event, value) => setRegistrationField("supportUri", value)}
              isDisabled={formDisabled}
              isRequired
            >
              {supportUriOptions.map((supportUri) => (
                <FormSelectOption key={supportUri} value={supportUri} label={supportUri} />
              ))}
            </FormSelect>
          </FormGroup>
        )}

        {infoUriOptions.length > 1 && (
          <FormGroup
            label={t("eudiHubRegistrationInfoUri")}
            fieldId="eudiHubRegistrationInfoUri"
            labelIcon={
              <HelpLabel
                helpText={t("eudiHubRegistrationInfoUriHelp")}
                fieldLabelId="eudiHubRegistrationInfoUri"
              />
            }
            isRequired
          >
            <FormSelect
              id="eudiHubRegistrationInfoUri"
              data-testid="eudiHubRegistrationInfoUri"
              value={registration.infoUri}
              onChange={(_event, value) => setRegistrationField("infoUri", value)}
              isDisabled={formDisabled}
              isRequired
            >
              {infoUriOptions.map((infoUri) => (
                <FormSelectOption key={infoUri} value={infoUri} label={infoUri} />
              ))}
            </FormSelect>
          </FormGroup>
        )}

        <FormGroup
          label={t("eudiHubRegistrationName")}
          fieldId="eudiHubRegistrationName"
          labelIcon={
            <HelpLabel
              helpText={t("eudiHubRegistrationNameHelp")}
              fieldLabelId="eudiHubRegistrationName"
            />
          }
        >
          <TextInput
            id="eudiHubRegistrationName"
            data-testid="eudiHubRegistrationName"
            value={registration.name}
            onChange={(_event, value) => setRegistrationField("name", value)}
            maxLength={MAX_CERTIFICATE_NAME_LENGTH}
            isDisabled={formDisabled}
          />
        </FormGroup>

        {registration.result && (
          <FormGroup
            label={t("eudiHubRegistrationResult")}
            fieldId="eudiHubRegistrationResult"
            labelIcon={
              <HelpLabel
                helpText={t("eudiHubRegistrationResultHelp")}
                fieldLabelId="eudiHubRegistrationResult"
              />
            }
          >
            <TextArea
              id="eudiHubRegistrationResult"
              data-testid="eudiHubRegistrationResult"
              value={registration.result.registrationCertificate}
              readOnly
              readOnlyVariant="default"
              rows={6}
              resizeOrientation="vertical"
            />
            <FormHelperText>
              <HelperText>
                {registration.result.expirationDate && (
                  <HelperTextItem>
                    {t("eudiHubRegistrationExpires", {
                      date: new Date(registration.result.expirationDate).toLocaleString(),
                    })}
                  </HelperTextItem>
                )}
                {registration.result.reusedCertificate && (
                  <HelperTextItem>{t("eudiHubRegistrationCertificateReusedHint")}</HelperTextItem>
                )}
              </HelperText>
            </FormHelperText>
          </FormGroup>
        )}

        <ActionGroup>
          <Button
            variant="primary"
            type="submit"
            data-testid="eudiHubRegistrationCertificate-save"
            isDisabled={!canRequestRegistration}
            isLoading={registrationRequesting}
          >
            {t("eudiHubRegistrationRequest")}
          </Button>
          <Button
            variant="link"
            type="button"
            data-testid="eudiHubRegistrationCertificate-reset"
            isDisabled={registrationRequesting}
            onClick={() => {
              const target = registrationTargetOptions.find(
                (candidate) => candidate.id === registration.targetId,
              );
              let next = createDefaultRegistrationForm();
              if (target) {
                next = withRegistrationTarget(next, target);
              }
              onTokenChange("");
              setRegistration({
                ...next,
                kind: registration.kind,
                targetId: target?.id ?? "",
              });
            }}
          >
            {t("eudiHubReset")}
          </Button>
        </ActionGroup>
      </Form>
    </PageSection>
  );
};
