import {
  ActionGroup,
  AlertVariant,
  Button,
  Form,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  PageSection,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useAlerts } from "@keycloak/keycloak-ui-shared";
import { useEnvironment, useRealm } from "@keycloak/keycloak-admin-ui";
import {
  requestAccessCertificate,
  type EudiHubEnvironment,
  type EudiHubOrganization,
} from "../api";
import { HelpLabel } from "../HelpLabel";
import { ConnectionFields, PortalTokenGuidance } from "./ConnectionFields";
import {
  createDefaultCertificateName,
  MAX_CERTIFICATE_NAME_LENGTH,
  normalizeToken,
} from "./helpers";

type AccessCertificateTabProps = {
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
  supportUriOptions: string[];
};

export const AccessCertificateTab = ({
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
  supportUriOptions,
}: AccessCertificateTabProps) => {
  const { t } = useTranslation();
  const { keycloak } = useEnvironment();
  const { realm } = useRealm();
  const { addAlert, addError } = useAlerts();
  const [supportUri, setSupportUri] = useState("");
  const [name, setName] = useState(createDefaultCertificateName);
  const [requesting, setRequesting] = useState(false);
  const [accessCertificate, setAccessCertificate] = useState<string | null>(null);
  const issuanceAbort = useRef<AbortController | null>(null);

  useEffect(() => {
    setSupportUri((current) =>
      supportUriOptions.includes(current) ? current : (supportUriOptions[0] ?? ""),
    );
  }, [supportUriOptions]);

  // Abort a pending issuance if the token or realm changes, or the page is
  // left, so a stale response cannot populate another context.
  useEffect(
    () => () => {
      issuanceAbort.current?.abort();
    },
    [token, realm],
  );

  const certificateRequested = accessCertificate !== null;
  const formDisabled = requesting || certificateRequested;
  const supportUriIsValid =
    supportUriOptions.length === 0 || supportUriOptions.includes(supportUri);
  const canRequest =
    tokenIsJwt &&
    !!organizationId &&
    environmentOptions.includes(environment) &&
    supportUriIsValid &&
    !organizationsLoading &&
    !formDisabled;

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!canRequest) {
      return;
    }

    const controller = new AbortController();
    issuanceAbort.current = controller;
    setRequesting(true);
    try {
      await keycloak.updateToken(30);
      if (controller.signal.aborted) {
        return;
      }
      const adminToken = keycloak.token;
      if (!adminToken) {
        throw new Error("The admin console session has no access token.");
      }

      const result = await requestAccessCertificate(
        realm,
        adminToken,
        {
          token: normalizeToken(token),
          organizationId,
          environment,
          supportUri,
          name: name.trim(),
        },
        controller.signal,
      );
      if (controller.signal.aborted) {
        return;
      }
      setAccessCertificate(result.accessCertificate);
      if (result.name && result.name !== name) {
        setName(result.name);
      }
      // The portal token is a short-lived secret; clear it while keeping the
      // submitted organization context visible and disabled.
      onClearTokenAfterSuccess();
      addAlert(t("eudiHubCertificateRequestSuccess"), AlertVariant.success);
    } catch (error) {
      if (controller.signal.aborted) {
        return;
      }
      addError("eudiHubCertificateRequestError", error);
    } finally {
      if (issuanceAbort.current === controller) {
        issuanceAbort.current = null;
        setRequesting(false);
      }
    }
  };

  return (
    <PageSection variant="light" className="keycloak__form">
      <Form isHorizontal onSubmit={submit}>
        <ConnectionFields
          idPrefix="eudiHub"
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

        {supportUriOptions.length > 1 && (
          <FormGroup
            label={t("eudiHubSupportUri")}
            fieldId="eudiHubSupportUri"
            labelIcon={
              <HelpLabel helpText={t("eudiHubSupportUriHelp")} fieldLabelId="eudiHubSupportUri" />
            }
            isRequired
          >
            <FormSelect
              id="eudiHubSupportUri"
              data-testid="eudiHubSupportUri"
              value={supportUri}
              onChange={(_event, value) => setSupportUri(value)}
              isDisabled={formDisabled || organizationsLoading}
              isRequired
            >
              {supportUriOptions.map((option) => (
                <FormSelectOption key={option} value={option} label={option} />
              ))}
            </FormSelect>
          </FormGroup>
        )}

        <FormGroup
          label={t("eudiHubName")}
          fieldId="eudiHubName"
          labelIcon={<HelpLabel helpText={t("eudiHubNameHelp")} fieldLabelId="eudiHubName" />}
        >
          <TextInput
            id="eudiHubName"
            data-testid="eudiHubName"
            value={name}
            onChange={(_event, value) => setName(value)}
            maxLength={MAX_CERTIFICATE_NAME_LENGTH}
            isDisabled={formDisabled}
          />
        </FormGroup>

        {accessCertificate !== null && (
          <FormGroup
            label={t("eudiHubAccessCertificate")}
            fieldId="eudiHubAccessCertificate"
            labelIcon={
              <HelpLabel
                helpText={t("eudiHubAccessCertificateHelp")}
                fieldLabelId="eudiHubAccessCertificate"
              />
            }
          >
            <TextArea
              id="eudiHubAccessCertificate"
              data-testid="eudiHubAccessCertificate"
              value={accessCertificate}
              readOnly
              readOnlyVariant="default"
              rows={6}
              resizeOrientation="vertical"
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem>{t("eudiHubAccessCertificateHelp")}</HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
        )}

        <ActionGroup>
          <Button
            variant="primary"
            type="submit"
            data-testid="eudiHubAccessCertificate-save"
            isDisabled={!canRequest}
            isLoading={requesting}
          >
            {t("eudiHubRequestCertificate")}
          </Button>
          <Button
            variant="link"
            type="button"
            data-testid="eudiHubAccessCertificate-reset"
            isDisabled={requesting}
            onClick={() => {
              onTokenChange("");
              setName(createDefaultCertificateName());
              setSupportUri(supportUriOptions[0] ?? "");
              setAccessCertificate(null);
            }}
          >
            {t("eudiHubReset")}
          </Button>
        </ActionGroup>
      </Form>
    </PageSection>
  );
};
